#include "../kanade_transport.h"
#include <stdio.h>
#include <string.h>

/* Test-only stdin/stdout driver. Never run with production credentials. */
int main(void) {
    uint64_t h, retired = 0;
    char line[KANADE_TRANSPORT_MAX_FRAME + 3];
    uint8_t out[KANADE_TRANSPORT_MAX_FRAME];
    if (kanade_transport_abi() != KANADE_TRANSPORT_ABI) return 1;
    h = kanade_transport_open();
    if (!h || kanade_transport_open()) return 2;
    puts("open");
    fflush(stdout);
    while (fgets(line, sizeof(line), stdin)) {
        size_t n = strcspn(line, "\r\n");
        line[n] = 0;
        if (!strcmp(line, "poll")) {
            int32_t got = kanade_transport_poll(h, out, sizeof(out));
            if (got > 0) fwrite(out, 1, (size_t)got, stdout), putchar('\n');
            else printf("%d\n", (int)got);
        } else if (!strcmp(line, "close")) {
            retired = h;
            kanade_transport_close(h);
            kanade_transport_close(h);
            if (kanade_transport_poll(h, out, sizeof(out)) >= 0) return 3;
            puts("closed");
        } else if (!strcmp(line, "reopen")) {
            h = kanade_transport_open();
            if (!h || h == retired) return 4;
            if (kanade_transport_send(retired, (const uint8_t *)"{}", 2) >= 0) return 5;
            kanade_transport_close(retired);
            if (kanade_transport_poll(h, out, sizeof(out)) != 0) return 6;
            puts("open");
        } else if (line[0] == '{') {
            printf("%d\n", (int)kanade_transport_send(h, (const uint8_t *)line, (uint32_t)n));
        } else {
            kanade_transport_close(h);
            return 7;
        }
        fflush(stdout);
    }
    kanade_transport_close(h);
    return 0;
}
