/*
 * no_biometrics.c - answers for com.apple.biometrickitd, which this port turns off.
 *
 * Touch ID and Face ID need the Secure Enclave, so there is nothing for biometrickitd to do. Its
 * client in coreauthd reconnects without a pause while the service does not exist, though, and
 * keeps a CPU core busy. launchd starts this program under the name of the service instead. It
 * answers every request with an empty reply, which clients take as an error, and they stop asking.
 */
#include <dispatch/dispatch.h>
#include <xpc/xpc.h>

int main(void) {
    xpc_connection_t listener = xpc_connection_create_mach_service(
        "com.apple.biometrickitd", dispatch_get_main_queue(), XPC_CONNECTION_MACH_SERVICE_LISTENER);
    xpc_connection_set_event_handler(listener, ^(xpc_object_t client) {
        if (xpc_get_type(client) != XPC_TYPE_CONNECTION) return;
        xpc_connection_set_event_handler((xpc_connection_t)client, ^(xpc_object_t message) {
            if (xpc_get_type(message) != XPC_TYPE_DICTIONARY) return;
            xpc_object_t reply = xpc_dictionary_create_reply(message);
            if (!reply) return;
            xpc_connection_send_message((xpc_connection_t)client, reply);
            xpc_release(reply);
        });
        xpc_connection_resume((xpc_connection_t)client);
    });
    xpc_connection_resume(listener);
    dispatch_main();
}
