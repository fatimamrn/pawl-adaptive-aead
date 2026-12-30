/* Measures the profile cycles inside the final binary. */
#ifndef NODE_SELFBENCH_H_
#define NODE_SELFBENCH_H_

#include <stdint.h>

/* Runs the whole measurement and prints it; returns the number of failed checks. */
uint32_t node_selfbench_run(void);

#endif /* NODE_SELFBENCH_H_ */
