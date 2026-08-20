/* Freestanding math.h stub for the BRIDGE Embench port.
 * Only sqrt() is actually needed (wikisort); the rest are declarations so
 * benches that include math.h compile. */
#ifndef SHIM_MATH_H
#define SHIM_MATH_H
double sqrt(double x);
double fabs(double x);
#endif
