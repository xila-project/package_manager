/* The note of a program for Xila 0.1, which the Xila SDK writes in each program. */
__attribute__((section(".note.xila.abi"), aligned(4), used)) static const struct {
    unsigned name_size, descriptor_size, type;
    char name[8];
    unsigned version;
} version_note = {5, 4, 1, "XILA", 1};
