/*
 * ipad_ramdiskd.c - Minimal zero-dependency iPadOS RestoreRamDisk
 *                   installer & rescue daemon (TCP over usbmuxd / iproxy).
 *
 * Runs as a LaunchDaemon inside the iPadOS RestoreRamDisk alongside Apple's
 * restored_external (which brings up USB/usbmuxd). Listens on 127.0.0.1:2222
 * (or 0.0.0.0:2222) for `iproxy 2222 2222` from the host Mac.
 *
 * Line protocol (each request ends with '\n'):
 *   PING
 *   LSDEV
 *   MKVOL <volname>           -> /sbin/newfs_apfs -A -i -v <volname> /dev/disk1
 *   RMVOL <dev>               -> APFSVolumeDelete(<dev>) (guarded: disk1sN N>=8, role==0 only)
 *   MOUNT <dev> <dir>         -> /sbin/mount_apfs <dev> <dir>
 *   UMOUNT <dir>              -> /sbin/umount <dir>
 *   EXEC <cmd...>             -> /bin/sh-free direct execv of absolute binary + args
 *   UNTAR <dir>               -> stream POSIX ustar tar archive until two 512B zero blocks
 *   GET <path>                -> returns "OK <size>\n" + raw bytes
 *   PUT <path> <size>         -> reads <size> raw bytes and writes atomically
 *   QUIT
 */

#include <arpa/inet.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

/* ---------------------------------------------------------------------------
 * Native RestoreRamDisk on-screen progress bar via IOMobileFramebuffer + IOSurface
 * (same framebuffer mechanism Apple's restored_external / libprogressui uses).
 * Fully dlopen()-based and defensive: if unavailable, silently no-ops.
 * --------------------------------------------------------------------------- */
typedef struct { int x, y, w, h; } fb_rect_t;
typedef struct { size_t width, height; } fb_size_t;

typedef int (*iomfb_get_main_fn)(void **fb_out);
typedef int (*iomfb_get_layer_surf_fn)(void *fb, int surface_idx, void **surf_out);
typedef int (*iomfb_swap_begin_fn)(void *fb, int *token_out);
typedef int (*iomfb_swap_set_layer_fn)(void *fb, int layer_idx, void *surf, fb_rect_t bounds, fb_rect_t frame, int flags);
typedef int (*iomfb_swap_end_fn)(void *fb);

typedef int (*iosurf_lock_fn)(void *surf, uint32_t opts, uint32_t *seed);
typedef int (*iosurf_unlock_fn)(void *surf, uint32_t opts, uint32_t *seed);
typedef void *(*iosurf_base_fn)(void *surf);
typedef size_t (*iosurf_dim_fn)(void *surf);

static struct {
    int inited;
    int available;
    void *fb;
    void *surf;
    size_t width;
    size_t height;
    size_t stride;
    int bar_detected;
    int bar_x, bar_y, bar_w, bar_h;
    int last_permille;
    iomfb_swap_begin_fn swap_begin;
    iomfb_swap_set_layer_fn swap_set_layer;
    iomfb_swap_end_fn swap_end;
    iosurf_lock_fn surf_lock;
    iosurf_unlock_fn surf_unlock;
    iosurf_base_fn surf_base;
} g_fb = { .last_permille = -1 };

static int is_track_pixel(uint32_t px) {
    /* Apple's unfilled restore progress bar track is a uniform neutral gray on pure black (or white) */
    uint8_t b = px & 0xFF, g = (px >> 8) & 0xFF, r = (px >> 16) & 0xFF;
    int lum = (r + g + b) / 3;
    int spread = abs((int)r - (int)g) + abs((int)g - (int)b);
    return (lum >= 25 && lum <= 210 && spread <= 18);
}

static void fb_detect_existing_bar(const uint8_t *base) {
    if (g_fb.bar_detected) return;
    int W = (int)g_fb.width;
    int H = (int)g_fb.height;
    int min_w = W / 8;
    int best_y0 = -1, best_y1 = -1, best_x0 = W, best_x1 = -1;

    /* Scan lower half (below the centered Apple logo) for Apple's already-drawn unfilled track */
    int y_start = (H * 54) / 100;
    int y_end = (H * 90) / 100;
    int cur_y0 = -1, cur_x0 = W, cur_x1 = -1;
    for (int y = y_start; y < y_end; y++) {
        const uint32_t *row = (const uint32_t *)(base + (size_t)y * g_fb.stride);
        int rx0 = -1, rx1 = -1, count = 0;
        for (int x = W / 8; x < (W * 7) / 8; x++) {
            if (is_track_pixel(row[x])) {
                if (rx0 < 0) rx0 = x;
                rx1 = x;
                count++;
            }
        }
        if (rx0 >= 0 && (rx1 - rx0 + 1) >= min_w && count >= (rx1 - rx0) / 2) {
            if (cur_y0 < 0) { cur_y0 = y; cur_x0 = rx0; cur_x1 = rx1; }
            else {
                if (rx0 < cur_x0) cur_x0 = rx0;
                if (rx1 > cur_x1) cur_x1 = rx1;
            }
            best_y0 = cur_y0; best_y1 = y; best_x0 = cur_x0; best_x1 = cur_x1;
        } else if (cur_y0 >= 0) {
            if (best_y1 - best_y0 + 1 >= 4) break;
            cur_y0 = -1;
        }
    }

    if (best_y0 >= 0 && (best_y1 - best_y0 + 1) >= 4 && (best_y1 - best_y0 + 1) <= 48) {
        g_fb.bar_x = best_x0;
        g_fb.bar_y = best_y0;
        g_fb.bar_w = best_x1 - best_x0 + 1;
        g_fb.bar_h = best_y1 - best_y0 + 1;
    } else {
        int mindim = (W < H) ? W : H;
        g_fb.bar_w = (mindim * 36) / 100;
        g_fb.bar_h = mindim / 130;
        if (g_fb.bar_h < 10) g_fb.bar_h = 10;
        if (g_fb.bar_h & 1) g_fb.bar_h++;
        g_fb.bar_x = (W - g_fb.bar_w) / 2;
        g_fb.bar_y = (H * 62) / 100;
        if (g_fb.bar_y + g_fb.bar_h >= H) g_fb.bar_y = H - g_fb.bar_h - 16;
    }
    g_fb.bar_detected = 1;
}

static void fb_init_once(void) {
    if (g_fb.inited) return;
    g_fb.inited = 1;

    void *iomfb = dlopen("/System/Library/PrivateFrameworks/IOMobileFramebuffer.framework/IOMobileFramebuffer", RTLD_LAZY);
    void *iosurf = dlopen("/System/Library/Frameworks/IOSurface.framework/IOSurface", RTLD_LAZY);
    if (!iomfb || !iosurf) return;

    iomfb_get_main_fn get_main = (iomfb_get_main_fn)dlsym(iomfb, "IOMobileFramebufferGetMainDisplay");
    iomfb_get_layer_surf_fn get_surf = (iomfb_get_layer_surf_fn)dlsym(iomfb, "IOMobileFramebufferGetLayerDefaultSurface");
    g_fb.swap_begin = (iomfb_swap_begin_fn)dlsym(iomfb, "IOMobileFramebufferSwapBegin");
    g_fb.swap_set_layer = (iomfb_swap_set_layer_fn)dlsym(iomfb, "IOMobileFramebufferSwapSetLayer");
    g_fb.swap_end = (iomfb_swap_end_fn)dlsym(iomfb, "IOMobileFramebufferSwapEnd");

    g_fb.surf_lock = (iosurf_lock_fn)dlsym(iosurf, "IOSurfaceLock");
    g_fb.surf_unlock = (iosurf_unlock_fn)dlsym(iosurf, "IOSurfaceUnlock");
    g_fb.surf_base = (iosurf_base_fn)dlsym(iosurf, "IOSurfaceGetBaseAddress");
    iosurf_dim_fn get_w = (iosurf_dim_fn)dlsym(iosurf, "IOSurfaceGetWidth");
    iosurf_dim_fn get_h = (iosurf_dim_fn)dlsym(iosurf, "IOSurfaceGetHeight");
    iosurf_dim_fn get_bpr = (iosurf_dim_fn)dlsym(iosurf, "IOSurfaceGetBytesPerRow");

    if (!get_main || !get_surf || !g_fb.surf_lock || !g_fb.surf_unlock ||
        !g_fb.surf_base || !get_w || !get_h || !get_bpr) return;

    if (get_main(&g_fb.fb) != 0 || !g_fb.fb) return;
    if (get_surf(g_fb.fb, 0, &g_fb.surf) != 0 || !g_fb.surf) return;

    g_fb.width = get_w(g_fb.surf);
    g_fb.height = get_h(g_fb.surf);
    g_fb.stride = get_bpr(g_fb.surf);
    if (g_fb.width < 100 || g_fb.height < 100 || g_fb.stride < g_fb.width * 4) return;
    g_fb.available = 1;
}

static void fb_draw_progress(int permille) {
    if (permille < 0) permille = 0;
    if (permille > 1000) permille = 1000;
    if (permille != 0 && permille != 1000 && abs(permille - g_fb.last_permille) < 5) return;

    fb_init_once();
    if (!g_fb.available) return;

    if (g_fb.surf_lock(g_fb.surf, 0, NULL) != 0) return;
    uint8_t *base = (uint8_t *)g_fb.surf_base(g_fb.surf);
    if (base) {
        fb_detect_existing_bar(base);
        int x0 = g_fb.bar_x;
        int y0 = g_fb.bar_y;
        int bar_w = g_fb.bar_w;
        int bar_h = g_fb.bar_h;
        int r = bar_h / 2;

        int fill_w = (int)(((int64_t)bar_w * permille) / 1000);
        const uint32_t col_track = 0xFF3A3A3CU; /* dark gray track (BGRA) */
        const uint32_t col_fill  = 0xFFFFFFFFU; /* pure white fill (BGRA) */

        for (int dy = 0; dy < bar_h; dy++) {
            uint32_t *row = (uint32_t *)(base + (size_t)(y0 + dy) * g_fb.stride);
            int cy = dy - r;
            int cy2 = cy * cy;
            int r2 = r * r;
            for (int dx = 0; dx < bar_w; dx++) {
                /* Rounded capsule end-caps */
                if (dx < r) {
                    int cx = r - dx;
                    if (cx * cx + cy2 > r2) continue;
                } else if (dx >= bar_w - r) {
                    int cx = dx - (bar_w - r - 1);
                    if (cx * cx + cy2 > r2) continue;
                }
                row[x0 + dx] = (dx < fill_w) ? col_fill : col_track;
            }
        }
    }
    g_fb.surf_unlock(g_fb.surf, 0, NULL);

    if (g_fb.swap_begin && g_fb.swap_set_layer && g_fb.swap_end) {
        int token = 0;
        if (g_fb.swap_begin(g_fb.fb, &token) == 0) {
            fb_rect_t full = { 0, 0, (int)g_fb.width, (int)g_fb.height };
            g_fb.swap_set_layer(g_fb.fb, 0, g_fb.surf, full, full, 0);
            g_fb.swap_end(g_fb.fb);
        }
    }
    g_fb.last_permille = permille;
}

static ssize_t write_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t n = write(fd, p + done, len - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        done += (size_t)n;
    }
    return (ssize_t)done;
}

static ssize_t read_exact(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    size_t done = 0;
    while (done < len) {
        ssize_t n = read(fd, p + done, len - done);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return (ssize_t)done;
        done += (size_t)n;
    }
    return (ssize_t)done;
}

static ssize_t read_line(int fd, char *buf, size_t cap) {
    size_t i = 0;
    while (i + 1 < cap) {
        char c;
        ssize_t n = read(fd, &c, 1);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) break;
        if (c == '\r') continue;
        if (c == '\n') break;
        buf[i++] = c;
    }
    buf[i] = '\0';
    return (ssize_t)i;
}

static void send_str(int fd, const char *s) {
    (void)write_all(fd, s, strlen(s));
}

static void mkdirs(const char *path, mode_t mode) {
    char tmp[1024];
    size_t len = strlen(path);
    if (len == 0 || len >= sizeof(tmp)) return;
    memcpy(tmp, path, len + 1);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            mkdir(tmp, mode);
            *p = '/';
        }
    }
    mkdir(tmp, mode);
}

static int run_cmd_capture(int client_fd, char *const argv[]) {
    int pfd[2];
    if (pipe(pfd) != 0) return -1;

    posix_spawn_file_actions_t fa;
    posix_spawn_file_actions_init(&fa);
    posix_spawn_file_actions_adddup2(&fa, pfd[1], STDOUT_FILENO);
    posix_spawn_file_actions_adddup2(&fa, pfd[1], STDERR_FILENO);
    posix_spawn_file_actions_addclose(&fa, pfd[0]);
    posix_spawn_file_actions_addclose(&fa, pfd[1]);

    pid_t pid = -1;
    int rc = posix_spawn(&pid, argv[0], &fa, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    close(pfd[1]);
    if (rc != 0) {
        close(pfd[0]);
        char msg[256];
        snprintf(msg, sizeof(msg), "ERR spawn %s: %s\n", argv[0], strerror(rc));
        send_str(client_fd, msg);
        return -1;
    }

    char buf[4096];
    ssize_t n;
    while ((n = read(pfd[0], buf, sizeof(buf))) > 0) {
        (void)write_all(client_fd, buf, (size_t)n);
    }
    close(pfd[0]);

    int status = 0;
    waitpid(pid, &status, 0);
    int code = WIFEXITED(status) ? WEXITSTATUS(status) : 128;
    char tail[64];
    snprintf(tail, sizeof(tail), "\nEXIT %d\n", code);
    send_str(client_fd, tail);
    return code;
}

static uint64_t parse_octal(const uint8_t *p, size_t n) {
    uint64_t v = 0;
    size_t i = 0;
    while (i < n && (p[i] == ' ' || p[i] == '\0')) i++;
    if (i < n && (p[i] & 0x80)) {
        /* GNU/POSIX base-256 big-endian integer */
        v = p[i++] & 0x7F;
        while (i < n) v = (v << 8) | p[i++];
        return v;
    }
    while (i < n && p[i] >= '0' && p[i] <= '7') {
        v = (v << 3) | (uint64_t)(p[i] - '0');
        i++;
    }
    return v;
}

static int is_zero_block(const uint8_t blk[512]) {
    for (int i = 0; i < 512; i++) {
        if (blk[i] != 0) return 0;
    }
    return 1;
}

static int has_dotdot_component(const char *p) {
    while (*p) {
        while (*p == '/') p++;
        if (!*p) break;
        const char *start = p;
        while (*p && *p != '/') p++;
        if ((p - start) == 2 && start[0] == '.' && start[1] == '.') return 1;
    }
    return 0;
}

static int handle_untar(int cfd, const char *root, uint64_t expected_bytes) {
    mkdirs(root, 0755);
    send_str(cfd, "READY\n");
    if (expected_bytes > 0) fb_draw_progress(0);

    uint8_t hdr[512];
    uint8_t iobuf[65536];
    char pax_path[2048] = {0};
    char pax_link[2048] = {0};
    uint64_t pax_size = (uint64_t)-1;
    uint32_t pax_flags = 0;
    int has_pax_uid = 0, has_pax_gid = 0;
    uid_t pax_uid = 0;
    gid_t pax_gid = 0;
    uint64_t files_ok = 0;
    uint64_t bytes_done = 0;
    int zero_blocks = 0;

    for (;;) {
        ssize_t r = read_exact(cfd, hdr, 512);
        if (r < 512) {
            send_str(cfd, "ERR truncated tar header\n");
            return -1;
        }
        bytes_done += 512;
        if (is_zero_block(hdr)) {
            if (++zero_blocks >= 2) break;
            continue;
        }
        zero_blocks = 0;

        char type = (char)hdr[156];
        uint64_t size = (pax_size != (uint64_t)-1) ? pax_size : parse_octal(hdr + 124, 12);
        mode_t mode = (mode_t)parse_octal(hdr + 100, 8);
        uid_t uid = has_pax_uid ? pax_uid : (uid_t)parse_octal(hdr + 108, 8);
        gid_t gid = has_pax_gid ? pax_gid : (gid_t)parse_octal(hdr + 116, 8);
        uint64_t pad = (512 - (size % 512)) % 512;

        /* PAX extended header ('x') or GNU longname/longlink ('L'/'K') */
        if (type == 'x' || type == 'L' || type == 'K') {
            uint8_t *ebuf = (uint8_t *)malloc((size_t)size + 1);
            if (!ebuf) { send_str(cfd, "ERR oom\n"); return -1; }
            if (read_exact(cfd, ebuf, (size_t)size) != (ssize_t)size) { free(ebuf); return -1; }
            ebuf[size] = 0;
            if (pad && read_exact(cfd, iobuf, (size_t)pad) != (ssize_t)pad) { free(ebuf); return -1; }
            bytes_done += size + pad;

            if (type == 'L') {
                snprintf(pax_path, sizeof(pax_path), "%s", (char *)ebuf);
            } else if (type == 'K') {
                snprintf(pax_link, sizeof(pax_link), "%s", (char *)ebuf);
            } else {
                /* Parse PAX key=value lines: "<len> <key>=<val>\n" */
                char *cur = (char *)ebuf;
                char *end = cur + size;
                while (cur < end) {
                    long rec_len = strtol(cur, NULL, 10);
                    if (rec_len <= 0 || cur + rec_len > end) break;
                    char *sp = strchr(cur, ' ');
                    if (sp && sp < cur + rec_len) {
                        char *eq = strchr(sp + 1, '=');
                        if (eq && eq < cur + rec_len) {
                            size_t klen = (size_t)(eq - (sp + 1));
                            size_t vlen = (size_t)((cur + rec_len) - (eq + 1));
                            if (vlen > 0 && eq[vlen] == '\n') vlen--;
                            if (klen == 4 && memcmp(sp + 1, "path", 4) == 0 && vlen < sizeof(pax_path)) {
                                memcpy(pax_path, eq + 1, vlen); pax_path[vlen] = '\0';
                            } else if (klen == 8 && memcmp(sp + 1, "linkpath", 8) == 0 && vlen < sizeof(pax_link)) {
                                memcpy(pax_link, eq + 1, vlen); pax_link[vlen] = '\0';
                            } else if (klen == 4 && memcmp(sp + 1, "size", 4) == 0) {
                                pax_size = strtoull(eq + 1, NULL, 10);
                            } else if (klen == 3 && memcmp(sp + 1, "uid", 3) == 0) {
                                pax_uid = (uid_t)strtoull(eq + 1, NULL, 10);
                                has_pax_uid = 1;
                            } else if (klen == 3 && memcmp(sp + 1, "gid", 3) == 0) {
                                pax_gid = (gid_t)strtoull(eq + 1, NULL, 10);
                                has_pax_gid = 1;
                            } else if (klen == 13 && memcmp(sp + 1, "SCHILY.fflags", 13) == 0 && vlen > 0) {
                                char fbuf[256];
                                size_t fl = vlen < sizeof(fbuf) - 1 ? vlen : sizeof(fbuf) - 1;
                                memcpy(fbuf, eq + 1, fl);
                                fbuf[fl] = '\0';
                                char *tok = fbuf;
                                while (tok && *tok) {
                                    char *comma = strchr(tok, ',');
                                    if (comma) *comma = '\0';
                                    if (strcmp(tok, "hidden") == 0) pax_flags |= UF_HIDDEN;
                                    else if (strcmp(tok, "opaque") == 0) pax_flags |= UF_OPAQUE;
                                    tok = comma ? comma + 1 : NULL;
                                }
                            }
                        }
                    }
                    cur += rec_len;
                }
            }
            free(ebuf);
            continue;
        }

        char rel[2048];
        if (pax_path[0]) {
            snprintf(rel, sizeof(rel), "%s", pax_path);
        } else {
            char prefix[156] = {0}, name[101] = {0};
            memcpy(name, hdr, 100);
            memcpy(prefix, hdr + 345, 155);
            if (prefix[0]) snprintf(rel, sizeof(rel), "%s/%s", prefix, name);
            else snprintf(rel, sizeof(rel), "%s", name);
        }
        char linkname[2048];
        if (pax_link[0]) {
            snprintf(linkname, sizeof(linkname), "%s", pax_link);
        } else {
            memset(linkname, 0, sizeof(linkname));
            memcpy(linkname, hdr + 157, 100);
        }
        uint32_t entry_flags = pax_flags;
        pax_path[0] = '\0';
        pax_link[0] = '\0';
        pax_size = (uint64_t)-1;
        pax_flags = 0;
        has_pax_uid = 0;
        has_pax_gid = 0;

        /* Skip leading ./ or / and reject .. path-component traversal (allow ".." inside filenames) */
        const char *rp = rel;
        while (*rp == '/' || (rp[0] == '.' && rp[1] == '/')) rp += (*rp == '/') ? 1 : 2;
        if (rp[0] == '\0' || strcmp(rp, ".") == 0 || has_dotdot_component(rp)) {
            uint64_t rem = size + pad;
            while (rem > 0) {
                size_t chunk = rem > sizeof(iobuf) ? sizeof(iobuf) : (size_t)rem;
                if (read_exact(cfd, iobuf, chunk) != (ssize_t)chunk) return -1;
                rem -= chunk;
            }
            continue;
        }

        char full[2560];
        snprintf(full, sizeof(full), "%s/%s", root, rp);
        size_t flen = strlen(full);
        while (flen > 1 && full[flen - 1] == '/') full[--flen] = '\0';

        /* Ensure parent directory exists */
        char *slash = strrchr(full, '/');
        if (slash && slash > full) {
            *slash = '\0';
            mkdirs(full, 0755);
            *slash = '/';
        }

        if (type == '5') {
            mode_t dmode = mode ? (mode & 07777) : 0755;
            mkdirs(full, dmode);
            (void)lchown(full, uid, gid);
            (void)chmod(full, dmode);
            if (entry_flags) (void)lchflags(full, entry_flags);
        } else if (type == '2') {
            unlink(full);
            (void)symlink(linkname, full);
            (void)lchown(full, uid, gid);
            if (entry_flags) (void)lchflags(full, entry_flags);
        } else if (type == '1') {
            const char *lp = linkname;
            while (*lp == '/' || (lp[0] == '.' && lp[1] == '/')) lp += (*lp == '/') ? 1 : 2;
            if (lp[0] != '\0' && !has_dotdot_component(lp)) {
                char lfull[2560];
                snprintf(lfull, sizeof(lfull), "%s/%s", root, lp);
                unlink(full);
                (void)link(lfull, full);
            }
        } else if (type == '0' || type == '\0') {
            unlink(full);
            int fd = open(full, O_WRONLY | O_CREAT | O_TRUNC, 0600);
            uint64_t rem = size;
            while (rem > 0) {
                size_t chunk = rem > sizeof(iobuf) ? sizeof(iobuf) : (size_t)rem;
                if (read_exact(cfd, iobuf, chunk) != (ssize_t)chunk) {
                    if (fd >= 0) close(fd);
                    return -1;
                }
                if (fd >= 0) (void)write_all(fd, iobuf, chunk);
                rem -= chunk;
                bytes_done += chunk;
                if (expected_bytes > 0 && (bytes_done & 0x7FFFFF) < chunk) {
                    int pm = (int)((bytes_done * 1000ULL) / expected_bytes);
                    fb_draw_progress(pm);
                }
            }
            if (fd >= 0) {
                (void)fchown(fd, uid, gid);
                (void)fchmod(fd, mode & 07777);
                if (entry_flags) (void)fchflags(fd, entry_flags);
                close(fd);
            }
            if (pad && read_exact(cfd, iobuf, (size_t)pad) != (ssize_t)pad) return -1;
            bytes_done += pad;
            files_ok++;
            continue;
        }

        /* Drain payload for non-regular entries (e.g. 'g' global PAX) */
        uint64_t rem = size + pad;
        while (rem > 0) {
            size_t chunk = rem > sizeof(iobuf) ? sizeof(iobuf) : (size_t)rem;
            if (read_exact(cfd, iobuf, chunk) != (ssize_t)chunk) return -1;
            rem -= chunk;
            bytes_done += chunk;
        }
        files_ok++;
    }

    if (expected_bytes > 0) fb_draw_progress(1000);

    /* Ensure stock macOS Data-volume top-level ownership & modes even when the
     * host tarball was archived non-root with --uid 0 --gid 0 (otherwise /Applications
     * ends up 0755 root:wheel and dragging .apps from DMGs fails with afpAccessDenied). */
    char pbuf[2560];
    struct stat dst_st;
    snprintf(pbuf, sizeof(pbuf), "%s/Applications", root);
    if (lstat(pbuf, &dst_st) == 0 && S_ISDIR(dst_st.st_mode)) {
        (void)lchown(pbuf, 0, 80);
        (void)chmod(pbuf, 0775);
    }
    snprintf(pbuf, sizeof(pbuf), "%s/Users", root);
    if (lstat(pbuf, &dst_st) == 0 && S_ISDIR(dst_st.st_mode)) {
        (void)lchown(pbuf, 0, 80);
        (void)chmod(pbuf, 0755);
    }
    snprintf(pbuf, sizeof(pbuf), "%s/cores", root);
    if (lstat(pbuf, &dst_st) == 0 && S_ISDIR(dst_st.st_mode)) {
        (void)lchown(pbuf, 0, 80);
        (void)chmod(pbuf, 01775);
    }
    snprintf(pbuf, sizeof(pbuf), "%s/Library/Caches", root);
    if (lstat(pbuf, &dst_st) == 0 && S_ISDIR(dst_st.st_mode)) {
        (void)lchown(pbuf, 0, 80);
        (void)chmod(pbuf, 01777);
    }
    snprintf(pbuf, sizeof(pbuf), "%s/Users/Shared", root);
    if (lstat(pbuf, &dst_st) == 0 && S_ISDIR(dst_st.st_mode)) {
        (void)lchown(pbuf, 0, 0);
        (void)chmod(pbuf, 01777);
    }

    char done[128];
    snprintf(done, sizeof(done), "OK UNTAR %llu entries\n", (unsigned long long)files_ok);
    send_str(cfd, done);
    return 0;
}

static void handle_client(int cfd) {
    char line[2048];
    for (;;) {
        ssize_t n = read_line(cfd, line, sizeof(line));
        if (n <= 0) break;

        if (strcmp(line, "PING") == 0) {
            send_str(cfd, "PONG ipad_ramdiskd v2\n");
        } else if (strcmp(line, "QUIT") == 0) {
            send_str(cfd, "BYE\n");
            break;
        } else if (strcmp(line, "LSDEV") == 0) {
            DIR *d = opendir("/dev");
            if (!d) { send_str(cfd, "ERR opendir /dev\n"); continue; }
            struct dirent *de;
            while ((de = readdir(d)) != NULL) {
                if (strncmp(de->d_name, "disk", 4) == 0) {
                    char out[128];
                    snprintf(out, sizeof(out), "/dev/%s\n", de->d_name);
                    send_str(cfd, out);
                }
            }
            closedir(d);
            send_str(cfd, "END\n");
        } else if (strcmp(line, "LSVOL") == 0) {
            /* Enumerate AppleAPFSVolume entries natively via IOKit + CoreFoundation
             * (zero /usr/sbin/ioreg / libncurses.5.4.dylib dependency in RestoreRamDisk). */
            void *iok = dlopen("/System/Library/Frameworks/IOKit.framework/IOKit", RTLD_LAZY);
            void *cf  = dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation", RTLD_LAZY);
            if (!iok || !cf) {
                send_str(cfd, "ERR dlopen(IOKit/CoreFoundation) failed\nEXIT 1\n");
                continue;
            }
            typedef void *(*io_match_fn)(const char *);
            typedef int (*io_get_svcs_fn)(uint32_t, void *, uint32_t *);
            typedef uint32_t (*io_next_fn)(uint32_t);
            typedef int (*io_rel_fn)(uint32_t);
            typedef void *(*io_prop_fn)(uint32_t, void *, void *, uint32_t);
            typedef void *(*cf_str_fn)(void *, const char *, uint32_t);
            typedef uint8_t (*cf_cstr_fn)(void *, char *, long, uint32_t);
            typedef uint8_t (*cf_num_fn)(void *, int, void *);
            typedef uint8_t (*cf_bool_fn)(void *);
            typedef unsigned long (*cf_type_fn)(void *);
            typedef unsigned long (*cf_get_type_fn)(void);
            typedef void (*cf_rel_fn)(void *);

            io_match_fn fn_match = (io_match_fn)dlsym(iok, "IOServiceMatching");
            io_get_svcs_fn fn_svcs = (io_get_svcs_fn)dlsym(iok, "IOServiceGetMatchingServices");
            io_next_fn fn_next = (io_next_fn)dlsym(iok, "IOIteratorNext");
            io_rel_fn fn_iorel = (io_rel_fn)dlsym(iok, "IOObjectRelease");
            io_prop_fn fn_prop = (io_prop_fn)dlsym(iok, "IORegistryEntryCreateCFProperty");
            cf_str_fn fn_cfstr = (cf_str_fn)dlsym(cf, "CFStringCreateWithCString");
            cf_cstr_fn fn_cstr = (cf_cstr_fn)dlsym(cf, "CFStringGetCString");
            cf_num_fn fn_num = (cf_num_fn)dlsym(cf, "CFNumberGetValue");
            cf_bool_fn fn_bool = (cf_bool_fn)dlsym(cf, "CFBooleanGetValue");
            cf_type_fn fn_tid = (cf_type_fn)dlsym(cf, "CFGetTypeID");
            cf_get_type_fn fn_str_tid = (cf_get_type_fn)dlsym(cf, "CFStringGetTypeID");
            cf_get_type_fn fn_num_tid = (cf_get_type_fn)dlsym(cf, "CFNumberGetTypeID");
            cf_get_type_fn fn_bool_tid = (cf_get_type_fn)dlsym(cf, "CFBooleanGetTypeID");
            cf_rel_fn fn_cfrel = (cf_rel_fn)dlsym(cf, "CFRelease");
            if (!fn_match || !fn_svcs || !fn_next || !fn_iorel || !fn_prop ||
                !fn_cfstr || !fn_cstr || !fn_num || !fn_bool || !fn_tid || !fn_cfrel) {
                send_str(cfd, "ERR dlsym(IOKit/CF) failed\nEXIT 1\n");
                continue;
            }
            uint32_t iter = 0;
            void *matching = fn_match("AppleAPFSVolume");
            if (!matching || fn_svcs(0, matching, &iter) != 0) {
                send_str(cfd, "ERR IOServiceGetMatchingServices(AppleAPFSVolume) failed\nEXIT 1\n");
                continue;
            }
            void *k_bsd  = fn_cfstr(NULL, "BSD Name", 0x08000100u);
            void *k_full = fn_cfstr(NULL, "FullName", 0x08000100u);
            void *k_name = fn_cfstr(NULL, "Name", 0x08000100u);
            void *k_role = fn_cfstr(NULL, "RoleValue", 0x08000100u);
            void *k_enc  = fn_cfstr(NULL, "Encrypted", 0x08000100u);
            void *k_used = fn_cfstr(NULL, "CapacityInUse", 0x08000100u);
            unsigned long tid_str  = fn_str_tid ? fn_str_tid() : 0;
            unsigned long tid_num  = fn_num_tid ? fn_num_tid() : 0;
            unsigned long tid_bool = fn_bool_tid ? fn_bool_tid() : 0;

            uint32_t svc;
            while ((svc = fn_next(iter)) != 0) {
                char bsd[64] = {0};
                char name[256] = {0};
                int64_t role = -1;
                int encrypted = 1;
                int64_t used = 0;

                void *p = fn_prop(svc, k_bsd, NULL, 0);
                if (p) {
                    if (fn_tid(p) == tid_str) fn_cstr(p, bsd, sizeof(bsd), 0x08000100u);
                    fn_cfrel(p);
                }
                p = fn_prop(svc, k_full, NULL, 0);
                if (!p) p = fn_prop(svc, k_name, NULL, 0);
                if (p) {
                    if (fn_tid(p) == tid_str) fn_cstr(p, name, sizeof(name), 0x08000100u);
                    fn_cfrel(p);
                }
                p = fn_prop(svc, k_role, NULL, 0);
                if (p) {
                    if (fn_tid(p) == tid_num) fn_num(p, 4 /* kCFNumberSInt64Type */, &role);
                    fn_cfrel(p);
                }
                p = fn_prop(svc, k_enc, NULL, 0);
                if (p) {
                    if (fn_tid(p) == tid_bool) encrypted = fn_bool(p) ? 1 : 0;
                    else if (fn_tid(p) == tid_num) { int64_t ev = 1; fn_num(p, 4, &ev); encrypted = ev ? 1 : 0; }
                    fn_cfrel(p);
                }
                p = fn_prop(svc, k_used, NULL, 0);
                if (p) {
                    if (fn_tid(p) == tid_num) fn_num(p, 4, &used);
                    fn_cfrel(p);
                }
                fn_iorel(svc);

                if (bsd[0]) {
                    /* Sanitize newlines/tabs in volume name */
                    for (char *q = name; *q; q++) {
                        if (*q == '\n' || *q == '\r' || *q == '\t') *q = ' ';
                    }
                    char out[512];
                    snprintf(out, sizeof(out), "VOL\t%s\t%lld\t%d\t%lld\t%s\n",
                             bsd, (long long)role, encrypted, (long long)used, name);
                    send_str(cfd, out);
                }
            }
            fn_iorel(iter);
            if (k_bsd) fn_cfrel(k_bsd);
            if (k_full) fn_cfrel(k_full);
            if (k_name) fn_cfrel(k_name);
            if (k_role) fn_cfrel(k_role);
            if (k_enc) fn_cfrel(k_enc);
            if (k_used) fn_cfrel(k_used);
            send_str(cfd, "EXIT 0\n");
        } else if (strncmp(line, "MKVOL ", 6) == 0) {
            char *vol = line + 6;
            char *argv[] = {"/sbin/newfs_apfs", "-A", "-i", "-v", vol, "/dev/disk1", NULL};
            run_cmd_capture(cfd, argv);
        } else if (strncmp(line, "RMVOL ", 6) == 0) {
            const char *dev = line + 6;
            /* Hard safety guard: only allow deleting non-stock slices /dev/disk1s<N> (N >= 8)
             * with APFS role == 0 (None). Stock iPadOS volumes occupy disk1s1..disk1s7 and carry
             * non-zero APFS roles (System/Preboot/xART/Hardware/Update/Data/VM). */
            unsigned slice = 0;
            char extra = '\0';
            if (sscanf(dev, "/dev/disk1s%u%c", &slice, &extra) != 1 || slice < 8) {
                char msg[256];
                snprintf(msg, sizeof(msg),
                         "REFUSED: RMVOL only allows /dev/disk1s<N> with N >= 8 (got '%s')\nEXIT 1\n", dev);
                send_str(cfd, msg);
                continue;
            }
            void *apfs = dlopen("/System/Library/PrivateFrameworks/APFS.framework/APFS", RTLD_LAZY);
            if (!apfs) {
                send_str(cfd, "ERR dlopen(APFS.framework) failed\nEXIT 1\n");
                continue;
            }
            typedef int (*apfs_role_fn)(const char *, uint16_t *, void *);
            typedef int (*apfs_del_fn)(const char *);
            apfs_role_fn fn_role = (apfs_role_fn)dlsym(apfs, "APFSVolumeRole");
            apfs_del_fn fn_del = (apfs_del_fn)dlsym(apfs, "APFSVolumeDelete");
            if (!fn_del) {
                send_str(cfd, "ERR dlsym(APFSVolumeDelete) failed\nEXIT 1\n");
                continue;
            }
            if (fn_role) {
                uint16_t role = 0xFFFF;
                int rrc = fn_role(dev, &role, NULL);
                if (rrc != 0) {
                    char msg[256];
                    snprintf(msg, sizeof(msg), "ERR APFSVolumeRole(%s) failed: %d\nEXIT 1\n", dev, rrc);
                    send_str(cfd, msg);
                    continue;
                }
                if (role != 0) {
                    char msg[256];
                    snprintf(msg, sizeof(msg),
                             "REFUSED: %s has non-zero APFS role 0x%x (stock iPadOS volume)\nEXIT 1\n",
                             dev, (unsigned)role);
                    send_str(cfd, msg);
                    continue;
                }
            }
            int drc = fn_del(dev);
            if (drc != 0) {
                char msg[256];
                snprintf(msg, sizeof(msg), "ERR APFSVolumeDelete(%s) failed: %d\nEXIT 1\n", dev, drc);
                send_str(cfd, msg);
            } else {
                char msg[160];
                snprintf(msg, sizeof(msg), "OK RMVOL %s\nEXIT 0\n", dev);
                send_str(cfd, msg);
            }
        } else if (strncmp(line, "MOUNT ", 6) == 0) {
            char *sp = strchr(line + 6, ' ');
            if (!sp) { send_str(cfd, "ERR usage: MOUNT <dev> <dir>\n"); continue; }
            *sp = '\0';
            char *dev = line + 6;
            char *dir = sp + 1;
            mkdirs(dir, 0755);
            char *argv[] = {"/sbin/mount_apfs", dev, dir, NULL};
            run_cmd_capture(cfd, argv);
        } else if (strcmp(line, "SYNC") == 0) {
            sync();
            send_str(cfd, "EXIT 0\n");
        } else if (strncmp(line, "UMOUNT ", 7) == 0) {
            sync();
            int urc = unmount(line + 7, 0);
            if (urc != 0) {
                char msg[256];
                snprintf(msg, sizeof(msg), "unmount(%s): %s\nEXIT 1\n", line + 7, strerror(errno));
                send_str(cfd, msg);
            } else {
                send_str(cfd, "EXIT 0\n");
            }
        } else if (strncmp(line, "EXEC ", 5) == 0) {
            char *argv[64];
            int argc = 0;
            char *tok = strtok(line + 5, " \t");
            while (tok && argc < 63) {
                argv[argc++] = tok;
                tok = strtok(NULL, " \t");
            }
            argv[argc] = NULL;
            if (argc == 0) { send_str(cfd, "ERR empty EXEC\n"); continue; }
            run_cmd_capture(cfd, argv);
        } else if (strncmp(line, "PROGRESS ", 9) == 0) {
            fb_draw_progress(atoi(line + 9));
            send_str(cfd, "OK PROGRESS\n");
        } else if (strncmp(line, "UNTAR ", 6) == 0) {
            char *arg = line + 6;
            uint64_t expected_bytes = 0;
            char *sp = strchr(arg, ' ');
            if (sp) {
                *sp = '\0';
                expected_bytes = strtoull(sp + 1, NULL, 10);
            }
            if (handle_untar(cfd, arg, expected_bytes) != 0) break;
        } else if (strncmp(line, "GET ", 4) == 0) {
            int fd = open(line + 4, O_RDONLY);
            if (fd < 0) {
                char msg[256];
                snprintf(msg, sizeof(msg), "ERR open: %s\n", strerror(errno));
                send_str(cfd, msg);
                continue;
            }
            struct stat st;
            if (fstat(fd, &st) != 0) { close(fd); send_str(cfd, "ERR fstat\n"); continue; }
            char hdr[64];
            snprintf(hdr, sizeof(hdr), "OK %lld\n", (long long)st.st_size);
            send_str(cfd, hdr);
            uint8_t buf[32768];
            ssize_t r;
            while ((r = read(fd, buf, sizeof(buf))) > 0) {
                if (write_all(cfd, buf, (size_t)r) < 0) break;
            }
            close(fd);
        } else if (strncmp(line, "PUT ", 4) == 0) {
            char *sp = strrchr(line + 4, ' ');
            if (!sp) { send_str(cfd, "ERR usage: PUT <path> <size>\n"); continue; }
            *sp = '\0';
            const char *path = line + 4;
            uint64_t sz = strtoull(sp + 1, NULL, 10);
            char parent_buf[2560];
            snprintf(parent_buf, sizeof(parent_buf), "%s", path);
            char *pslash = strrchr(parent_buf, '/');
            if (pslash && pslash > parent_buf) {
                *pslash = '\0';
                mkdirs(parent_buf, 0755);
            }
            char tmp_path[2560];
            snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", path);
            int fd = open(tmp_path, O_WRONLY | O_CREAT | O_TRUNC, 0644);
            if (fd < 0) { send_str(cfd, "ERR open\n"); continue; }
            send_str(cfd, "READY\n");
            uint8_t buf[32768];
            uint64_t rem = sz;
            int ok = 1;
            while (rem > 0) {
                size_t chunk = rem > sizeof(buf) ? sizeof(buf) : (size_t)rem;
                if (read_exact(cfd, buf, chunk) != (ssize_t)chunk) { ok = 0; break; }
                if (write_all(fd, buf, chunk) < 0) { ok = 0; break; }
                rem -= chunk;
            }
            close(fd);
            if (ok && rename(tmp_path, path) == 0) send_str(cfd, "OK PUT\n");
            else { unlink(tmp_path); send_str(cfd, "ERR PUT\n"); }
        } else {
            send_str(cfd, "ERR unknown command\n");
        }
    }
}

int main(int argc, char **argv) {
    signal(SIGPIPE, SIG_IGN);
    int port = (argc > 1) ? atoi(argv[1]) : 2222;

    int sfd = socket(AF_INET6, SOCK_STREAM, 0);
    int one = 1, zero = 0;
    if (sfd >= 0) {
        setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        setsockopt(sfd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
        struct sockaddr_in6 sin6;
        memset(&sin6, 0, sizeof(sin6));
        sin6.sin6_family = AF_INET6;
        sin6.sin6_addr = in6addr_any;
        sin6.sin6_port = htons((uint16_t)port);
        if (bind(sfd, (struct sockaddr *)&sin6, sizeof(sin6)) != 0) {
            close(sfd);
            sfd = -1;
        }
    }
    if (sfd < 0) {
        sfd = socket(AF_INET, SOCK_STREAM, 0);
        if (sfd < 0) return 1;
        setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
        struct sockaddr_in sin;
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_ANY);
        sin.sin_port = htons((uint16_t)port);
        if (bind(sfd, (struct sockaddr *)&sin, sizeof(sin)) != 0) return 2;
    }
    if (listen(sfd, 8) != 0) return 3;

    fprintf(stderr, "ipad_ramdiskd listening on port %d (dual-stack)\n", port);
    for (;;) {
        int cfd = accept(sfd, NULL, NULL);
        if (cfd < 0) {
            if (errno == EINTR) continue;
            sleep(1);
            continue;
        }
        handle_client(cfd);
        close(cfd);
    }
    return 0;
}
