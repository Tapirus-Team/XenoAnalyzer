/* The types of this binary, in C (see AGENTS.md).
 *
 * Declare structures, unions, enums and typedefs here. Extensions for what a reverse engineer
 * knows: a member's offset (`int32_t health @ 0x10;`), a structure's size
 * (`struct Player @size(0x240) { ... };`), an enum whose values combine (`enum Mask @flags`).
 * Members without an offset follow C's layout rules from the previous one. A structure takes
 * effect where a value is anchored to it: a `sig`'s parameter or result, a global's or a field's
 * type, or a C++ class of the same name.
 */
