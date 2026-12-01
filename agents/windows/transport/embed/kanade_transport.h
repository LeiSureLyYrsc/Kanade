#ifndef KANADE_TRANSPORT_H
#define KANADE_TRANSPORT_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KANADE_TRANSPORT_ABI 1u
#define KANADE_TRANSPORT_MAX_FRAME 8192u
#define KANADE_TRANSPORT_TERMINAL (-1)
#define KANADE_TRANSPORT_INVALID (-2)
#define KANADE_TRANSPORT_FULL (-3)

uint32_t kanade_transport_abi(void);
uint64_t kanade_transport_open(void);
int32_t kanade_transport_send(uint64_t h, const uint8_t *json, uint32_t len);
int32_t kanade_transport_poll(uint64_t h, uint8_t *out, uint32_t capacity);
void kanade_transport_close(uint64_t h);

#ifdef __cplusplus
}
#endif

#endif
