/// The note of a program for Xila 0.1, which the Xila SDK writes in each program.
#[used]
#[unsafe(link_section = ".note.xila.abi")]
static VERSION: [u32; 6] = [5, 4, 1, u32::from_ne_bytes(*b"XILA"), 0, 1];
