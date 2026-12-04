use std::collections::HashMap;

use anyhow::Result;
use nyxstone::{Nyxstone, NyxstoneConfig, Relocation};

const R_386_PC32: u32 = 2;
const R_X86_64_PLT32: u32 = 4;
const R_ARM_THM_CALL: u32 = 10;
const R_AARCH64_ADR_PREL_PG_HI21: u32 = 275;
const R_AARCH64_ADD_ABS_LO12_NC: u32 = 277;
const R_RISCV_CALL: u32 = 18;
const R_RISCV_CALL_PLT: u32 = 19;

/// Gives an empty label map, for an assembly that refers only to external symbols.
fn no_labels() -> HashMap<&'static str, u64> {
    HashMap::new()
}

/// Builds the expected relocation. `addend` is `None` for a REL target, which keeps the addend in the field.
fn relocation(address: u64, kind: u32, symbol: &str, addend: Option<i64>) -> Relocation {
    Relocation {
        address,
        kind,
        symbol: symbol.into(),
        has_addend: addend.is_some(),
        addend: addend.unwrap_or(0),
    }
}

#[test]
fn x86_32_call_to_an_extern_keeps_its_implicit_addend() -> Result<()> {
    let nyxstone = Nyxstone::new("i686-linux-gnu", NyxstoneConfig::default())?;

    let (instructions, relocations) =
        nyxstone.assemble_to_instructions_with_relocations("call ext", 0x1000, &no_labels(), &["ext"])?;

    // ELF i386 uses REL: the field holds the addend, which is -4 for a call.
    assert_eq!(instructions.len(), 1);
    assert_eq!(instructions[0].bytes, vec![0xe8, 0xfc, 0xff, 0xff, 0xff]);
    assert_eq!(relocations, vec![relocation(0x1001, R_386_PC32, "ext", None)]);
    Ok(())
}

#[test]
fn x86_32_relocates_only_the_extern_next_to_a_label() -> Result<()> {
    let nyxstone = Nyxstone::new("i686-linux-gnu", NyxstoneConfig::default())?;
    let labels = HashMap::from([(".lbl", 0x1100_u64)]);

    let (instructions, relocations) =
        nyxstone.assemble_to_instructions_with_relocations("jmp .lbl\ncall ext", 0x1000, &labels, &["ext"])?;

    // The label is in the same section, so the jump is resolved: 0x1005 + 0xfb = 0x1100.
    assert_eq!(instructions[0].bytes, vec![0xe9, 0xfb, 0x00, 0x00, 0x00]);
    assert_eq!(relocations, vec![relocation(0x1006, R_386_PC32, "ext", None)]);
    Ok(())
}

#[test]
fn relocations_are_sorted_by_address() -> Result<()> {
    let nyxstone = Nyxstone::new("i686-linux-gnu", NyxstoneConfig::default())?;

    let (_, relocations) =
        nyxstone.assemble_to_instructions_with_relocations("call b\ncall a", 0x1000, &no_labels(), &["a", "b"])?;

    assert_eq!(
        relocations,
        vec![
            relocation(0x1001, R_386_PC32, "b", None),
            relocation(0x1006, R_386_PC32, "a", None),
        ]
    );
    Ok(())
}

#[test]
fn an_undefined_name_that_is_not_extern_is_still_an_error() -> Result<()> {
    let nyxstone = Nyxstone::new("i686-linux-gnu", NyxstoneConfig::default())?;

    let result = nyxstone.assemble_to_instructions_with_relocations("call typo", 0x1000, &no_labels(), &["ext"]);

    assert!(result.is_err_and(|error| error.to_string().contains("Label undefined")));
    Ok(())
}

#[test]
fn a_label_used_as_an_absolute_value_keeps_the_bytes_of_assemble_with() -> Result<()> {
    let nyxstone = Nyxstone::new("i686-linux-gnu", NyxstoneConfig::default())?;
    let labels = HashMap::from([(".lbl", 0x2000_u64)]);

    // LLVM keeps a relocation against `.text` for this reference. It is not for an extern, so it is not given,
    // and the bytes are the same as without relocations.
    let (instructions, relocations) =
        nyxstone.assemble_to_instructions_with_relocations("mov eax, offset .lbl", 0x1000, &labels, &["ext"])?;

    assert_eq!(relocations, vec![]);
    assert_eq!(
        instructions[0].bytes,
        nyxstone.assemble_with("mov eax, offset .lbl", 0x1000, &labels)?
    );
    Ok(())
}

#[test]
fn x86_64_call_to_an_extern_has_an_explicit_addend() -> Result<()> {
    let nyxstone = Nyxstone::new("x86_64-linux-gnu", NyxstoneConfig::default())?;

    let (_, relocations) =
        nyxstone.assemble_to_instructions_with_relocations("call ext", 0x1000, &no_labels(), &["ext"])?;

    assert_eq!(relocations, vec![relocation(0x1001, R_X86_64_PLT32, "ext", Some(-4))]);
    Ok(())
}

#[test]
fn thumb_branch_to_an_extern_skips_the_label_checks_at_a_halfword_address() -> Result<()> {
    let nyxstone = Nyxstone::new("armv8m.main-none-eabi", NyxstoneConfig::default())?;

    // An address that is 2 but not 4 byte aligned makes Nyxstone prepend a bkpt, which must not move the
    // relocation.
    let (instructions, relocations) =
        nyxstone.assemble_to_instructions_with_relocations("bl ext", 0x1002, &no_labels(), &["ext"])?;

    assert_eq!(instructions.len(), 1);
    assert_eq!(instructions[0].address, 0x1002);
    assert_eq!(relocations, vec![relocation(0x1002, R_ARM_THM_CALL, "ext", None)]);
    Ok(())
}

#[test]
fn aarch64_page_reference_to_an_extern_is_left_to_the_linker() -> Result<()> {
    let nyxstone = Nyxstone::new("aarch64-linux-gnueabihf", NyxstoneConfig::default())?;

    let (instructions, relocations) = nyxstone.assemble_to_instructions_with_relocations(
        "adrp x0, ext\nadd x0, x0, :lo12:ext",
        0x1000,
        &no_labels(),
        &["ext"],
    )?;

    // Nyxstone resolves `adrp` against the runtime address for a label, but not for an extern.
    assert_eq!(instructions[0].bytes, vec![0x00, 0x00, 0x00, 0x90]);
    assert_eq!(
        relocations,
        vec![
            relocation(0x1000, R_AARCH64_ADR_PREL_PG_HI21, "ext", Some(0)),
            relocation(0x1004, R_AARCH64_ADD_ABS_LO12_NC, "ext", Some(0)),
        ]
    );
    Ok(())
}

#[test]
fn riscv_call_to_an_extern_has_one_relocation_for_both_instructions() -> Result<()> {
    let nyxstone = Nyxstone::new("riscv64-linux-gnu", NyxstoneConfig::default())?;

    let (instructions, relocations) =
        nyxstone.assemble_to_instructions_with_relocations("call ext", 0x1000, &no_labels(), &["ext"])?;

    // One relocation covers the `auipc` and the `jalr` of the pseudo instruction. LLVM 15 gives `R_RISCV_CALL`,
    // later versions give `R_RISCV_CALL_PLT`.
    assert_eq!(instructions[0].bytes.len(), 8);
    let kind = relocations
        .first()
        .map(|relocation| relocation.kind)
        .unwrap_or_default();
    assert!(
        [R_RISCV_CALL, R_RISCV_CALL_PLT].contains(&kind),
        "unexpected relocation type {kind}"
    );
    assert_eq!(relocations, vec![relocation(0x1000, kind, "ext", Some(0))]);
    Ok(())
}

#[test]
fn riscv_pcrel_pair_for_an_extern_is_an_error() -> Result<()> {
    let nyxstone = Nyxstone::new("riscv64-linux-gnu", NyxstoneConfig::default())?;

    // The `%pcrel_lo` relocation names the label of the `auipc`, not `ext`, so it cannot be given. Without it the
    // linker would leave the low 12 bits at 0.
    for assembly in [
        "lla a0, ext",
        "la a0, ext",
        "1: auipc a0, %pcrel_hi(ext)\naddi a0, a0, %pcrel_lo(1b)",
    ] {
        let result = nyxstone.assemble_to_instructions_with_relocations(assembly, 0x1000, &no_labels(), &["ext"]);

        assert!(
            result.is_err_and(|error| error
                .to_string()
                .contains("pairs with the %pcrel_hi of the external symbol 'ext'")),
            "'{assembly}' must be an error"
        );
    }
    Ok(())
}

#[test]
fn data_directives_carry_the_label_field_on_every_architecture() -> Result<()> {
    // LLVM 23 defers the data fixups against a defined symbol of the same
    // section and leaves their field zeroed, where earlier releases baked the
    // section-relative value into the field. Nyxstone reports only the
    // relocations for external symbols, so the field has to hold the value on
    // every version. The cases assemble data directives that refer to a label
    // next to an instruction that refers to the same label.
    struct Case {
        triple: &'static str,
        assembly: &'static str,
        address: u64,
        label: u64,
        expected: Vec<u8>,
    }

    let cases = vec![
        // i686: `mov eax, .lbl` + `.long .lbl`: the imm32 and the data word
        // hold the section-relative offset 0x100.
        Case {
            triple: "i686-linux-gnu",
            assembly: "mov eax, .lbl\n.long .lbl",
            address: 0x1000,
            label: 0x1100,
            expected: vec![0xa1, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00],
        },
        // armv7m: a 2-byte move, then a data word, at a start address that is
        // 2- but not 4-byte aligned (the assembler prepends and strips an
        // alignment breakpoint). The word holds the offset against the
        // effective base, which sits 2 bytes below the start address:
        // 0x1102 - 0x1000 = 0x102.
        Case {
            triple: "armv7m-none-eabi",
            assembly: "movs r0, #0\n.word .lbl",
            address: 0x1002,
            label: 0x1102,
            expected: vec![0x00, 0x20, 0x02, 0x01, 0x00, 0x00],
        },
        // armv8a (AArch64): an instruction and an 8-byte data word. LLVM 20
        // stores the value in the RELA addend of the relocation it keeps for
        // the field and leaves the field empty, which nyxstone drops because
        // it is not for an external symbol. LLVM 23 leaves the field empty
        // too, and nyxstone fills it with the resolved section-relative
        // offset 0x100 there.
        Case {
            triple: "aarch64-linux-gnueabihf",
            assembly: "nop\n.xword .lbl",
            address: 0x1000,
            label: 0x1100,
            expected: if env!("NYXSTONE_LLVM_MAJOR").parse::<u32>().unwrap_or(0) >= 23 {
                vec![0x1f, 0x20, 0x03, 0xd5, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
            } else {
                vec![0x1f, 0x20, 0x03, 0xd5, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]
            },
        },
    ];

    for case in cases {
        let nyxstone = Nyxstone::new(case.triple, NyxstoneConfig::default())?;
        let labels = HashMap::from([(".lbl", case.label)]);
        let bytes = nyxstone
            .assemble_with(case.assembly, case.address, &labels)
            .unwrap_or_else(|e| panic!("{}: {e}", case.triple));
        assert_eq!(bytes, case.expected, "{}: bytes of '{}'", case.triple, case.assembly);
    }
    Ok(())
}

#[test]
fn thumb_literal_load_carries_the_aligned_pc_relative_field() -> Result<()> {
    // The Thumb-2 literal load aligns its PC base down to the last 4-byte
    // boundary (`Align(PC, 4)`) and nyxstone validates the range and the
    // alignment of the label against that base.
    let nyxstone = Nyxstone::new("armv7m-none-eabi", NyxstoneConfig::default())?;

    // movs r0, #0 at 0x1002; the load sits at 0x1004, its base is
    // Align(0x1008, 4) = 0x1008, so the field holds 0x1100 - 0x1008 = 0xf8.
    let labels = HashMap::from([(".lbl", 0x1100_u64)]);
    let bytes = nyxstone.assemble_with("movs r0, #0\nldr r0, .lbl", 0x1002, &labels)?;
    assert_eq!(bytes, vec![0x00, 0x20, 0x3e, 0x48]);

    // A 4-byte-aligned but out-of-range label is an error, not silent bytes.
    let labels = HashMap::from([(".lbl", 0x2200_u64)]);
    let result = nyxstone.assemble_with("movs r0, #0\nldr r0, .lbl", 0x1002, &labels);
    assert!(result.is_err_and(|error| error.to_string().contains("out of range")));

    Ok(())
}
