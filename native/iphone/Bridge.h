#ifndef PRAEFECTUS_IPHONE_BRIDGE_H
#define PRAEFECTUS_IPHONE_BRIDGE_H
#include <stdint.h>
char *praefectus_iphone_call(const char *input);
void praefectus_iphone_begin(void);
// 0 configuration, 1 TCP, 2 handshake, 3 pairing verification, 4 tunnel,
// 5 service discovery, 6 capture service, 7 connected.
uint8_t praefectus_iphone_stage(void);
void praefectus_iphone_cancel(void);
void praefectus_iphone_free(char *output);
#endif
