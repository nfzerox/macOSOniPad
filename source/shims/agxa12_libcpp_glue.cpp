/*
 * agxa12_libcpp_glue.cpp - Provides the 8 libc++ ABI-tag B9fqe220106 /
 * __assign_external inline-deduplicated symbols imported as flat-namespace
 * weak binds by uncached iPadOS AGXMetalA12 and
 * AGXCompilerCoreG9G12 on macOS.
 */

#include <cstddef>
#include <istream>
#include <ostream>
#include <string>

extern "C" {

std::string *agx_str_assign_ext1(std::string *self, const char *s)
    __asm__("__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE17__assign_externalEPKc");
__attribute__((visibility("default")))
std::string *agx_str_assign_ext1(std::string *self, const char *s) {
    self->assign(s);
    return self;
}

std::string *agx_str_assign_ext2(std::string *self, const char *s, size_t n)
    __asm__("__ZNSt3__112basic_stringIcNS_11char_traitsIcEENS_9allocatorIcEEE17__assign_externalEPKcm");
__attribute__((visibility("default")))
std::string *agx_str_assign_ext2(std::string *self, const char *s, size_t n) {
    self->assign(s, n);
    return self;
}

std::ostream *agx_put_num_int(std::ostream *os, int v)
    __asm__("__ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEE25__put_num_integer_promoteB9fqe220106IiEERS3_T_");
__attribute__((visibility("default")))
std::ostream *agx_put_num_int(std::ostream *os, int v) {
    *os << v;
    return os;
}

std::ostream *agx_put_num_uint(std::ostream *os, unsigned int v)
    __asm__("__ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEE25__put_num_integer_promoteB9fqe220106IjEERS3_T_");
__attribute__((visibility("default")))
std::ostream *agx_put_num_uint(std::ostream *os, unsigned int v) {
    *os << v;
    return os;
}

std::ostream *agx_put_num_ull(std::ostream *os, unsigned long long v)
    __asm__("__ZNSt3__113basic_ostreamIcNS_11char_traitsIcEEE9__put_numB9fqe220106IyEERS3_T_");
__attribute__((visibility("default")))
std::ostream *agx_put_num_ull(std::ostream *os, unsigned long long v) {
    *os << v;
    return os;
}

std::istream *agx_in_arith_u16(std::istream *is, unsigned short *v)
    __asm__("__ZNSt3__118__input_arithmeticB9fqe220106ItcNS_11char_traitsIcEEEERNS_13basic_istreamIT0_T1_EES7_RT_");
__attribute__((visibility("default")))
std::istream *agx_in_arith_u16(std::istream *is, unsigned short *v) {
    *is >> *v;
    return is;
}

std::istream *agx_in_arith_u32(std::istream *is, unsigned int *v)
    __asm__("__ZNSt3__118__input_arithmeticB9fqe220106IjcNS_11char_traitsIcEEEERNS_13basic_istreamIT0_T1_EES7_RT_");
__attribute__((visibility("default")))
std::istream *agx_in_arith_u32(std::istream *is, unsigned int *v) {
    *is >> *v;
    return is;
}

std::istream *agx_in_arith_f32(std::istream *is, float *v)
    __asm__("__ZNSt3__118__input_arithmeticB9fqe220106IfcNS_11char_traitsIcEEEERNS_13basic_istreamIT0_T1_EES7_RT_");
__attribute__((visibility("default")))
std::istream *agx_in_arith_f32(std::istream *is, float *v) {
    *is >> *v;
    return is;
}

} /* extern "C" */
