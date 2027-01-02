// What `limits/src/lib.rs` gives an app. It says there what each of them does.
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

int limits_device(void);
int limits_answer(int device, uint32_t mtu, uint32_t batch, uint32_t acks, bool is_down, bool is_urgent, uint32_t work,
                  uint32_t helpers, uint8_t scale);
void limits_stage(uint8_t stage);
uint64_t limits_number(uint32_t which);
int limits_carry(bool is_down, int room, uint32_t connections);
uint64_t limits_carried(void);
void limits_carry_stop(void);
void limits_ciphers(double seconds);
void limits_table(char *to, size_t room);
