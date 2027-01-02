// What `limits/src/lib.rs` gives an app. It says there what each of them does.
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

int limits_device(void);
int limits_answer(int device, uint32_t mtu, uint32_t batch, bool is_down, uint32_t work);
void limits_stage(uint8_t stage);
uint64_t limits_number(uint32_t which);
int limits_carry(bool is_down);
uint64_t limits_carried(void);
void limits_carry_stop(void);
void limits_ciphers(char *to, size_t room);
