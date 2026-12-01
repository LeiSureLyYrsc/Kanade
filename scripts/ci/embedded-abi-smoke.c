#include "kanade_transport.h"
#include <stdint.h>
#include <windows.h>

/* A real compiler/linker/loader gate. No sockets, secrets or helper EXEs. */
int main(void) {
    uint8_t out[8192];
    if (kanade_transport_abi() != 1) return 1;
    for (int pass = 0; pass < 2; ++pass) {
        uint64_t h = kanade_transport_open();
        if (!h || kanade_transport_poll(h, out, sizeof(out)) != 0) return 2;
        const uint8_t bad[] = {'{','}'};
        if (kanade_transport_send(h, bad, sizeof(bad)) >= 0) {
            DWORD start = GetTickCount();
            while (kanade_transport_poll(h, out, sizeof(out)) >= 0) {
                if (GetTickCount() - start > 4000) return 3;
                Sleep(5);
            }
        }
        kanade_transport_close(h);
        kanade_transport_close(h);
        if (kanade_transport_poll(h, out, sizeof(out)) >= 0) return 4;
    }
    return 0;
}
