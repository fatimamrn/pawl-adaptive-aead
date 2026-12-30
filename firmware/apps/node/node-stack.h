/* Measures the stack depth by painting. */
#ifndef NODE_STACK_H_
#define NODE_STACK_H_

#include <stdint.h>

typedef struct {
  uint32_t depth;     /* _estack - lowest overwritten word of the painted window (bytes) */
  uint32_t heap;      /* heap size = current break - _ebss (bytes) */
  uint32_t gap;       /* lowest overwritten word - current break (bytes, 0 if overlapping) */
  uint32_t window;    /* painted window (bytes) */
  uint8_t sat;        /* 1: the lowest painted word was overwritten (result invalid) */
} node_stack_t;

/* Paint the window [break + guard, SP - margin) with interrupts masked */
void node_stack_paint(void);
void node_stack_report(node_stack_t *r);

#endif /* NODE_STACK_H_ */
