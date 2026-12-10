/*
 * ZVStudioENHook.c
 *
 * Self-contained ARM64 Mach-O __DATA_CONST,__got symbol rebinder for ZV Studio.
 * Works on jailed iOS 16..27 (both LiveContainer and standard sideloading) with
 * zero jailbreak / CydiaSubstrate dependencies.
 *
 * Defensive behavior:
 *   - Only rebinds ZVStudio's own app executable (never LiveContainer or system images).
 *   - Checks vm_protect() return codes before every write; fails gracefully without
 *     crashing if a future iOS policy restricts __DATA_CONST modification.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdbool.h>
#include <mach/mach.h>
#include <mach/vm_map.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>

extern void zv_install_objc_hooks(void);

extern void zv_hook_Text_StringProtocol(void)              __asm__("zv_hook_Text_StringProtocol");
extern void zv_hook_LSK_appendInterpolation_String(void)   __asm__("zv_hook_LSK_appendInterpolation_String");
extern void zv_hook_Label_StringProtocol(void)             __asm__("zv_hook_Label_StringProtocol");
extern void zv_hook_Button_StringProtocol(void)            __asm__("zv_hook_Button_StringProtocol");
extern void zv_hook_ButtonRole_StringProtocol(void)        __asm__("zv_hook_ButtonRole_StringProtocol");
extern void zv_hook_Section_StringProtocol(void)           __asm__("zv_hook_Section_StringProtocol");

typedef struct {
    const char *symbol;
    void *replacement;
} zv_rebind_t;

static const zv_rebind_t kRebindings[] = {
    {
        "_$s7SwiftUI4TextVyACxcSyRzlufC",
        (void *)&zv_hook_Text_StringProtocol
    },
    {
        "_$s7SwiftUI18LocalizedStringKeyV0D13InterpolationV06appendF0yySSF",
        (void *)&zv_hook_LSK_appendInterpolation_String
    },
    {
        "_$s7SwiftUI5LabelVA2A4TextVRszAA5ImageVRs_rlE_06systemE0ACyAeGGqd___SStcSyRd__lufC",
        (void *)&zv_hook_Label_StringProtocol
    },
    {
        "_$s7SwiftUI6ButtonVA2A4TextVRszrlE_6actionACyAEGqd___yyctcSyRd__lufC",
        (void *)&zv_hook_Button_StringProtocol
    },
    {
        "_$s7SwiftUI6ButtonVA2A4TextVRszrlE_4role6actionACyAEGqd___AA0C4RoleVSgyyctcSyRd__lufC",
        (void *)&zv_hook_ButtonRole_StringProtocol
    },
    {
        "_$s7SwiftUI7SectionVA2A4TextVRszAA4ViewR_AA05EmptyE0VRs0_rlE_7contentACyAEq_AHGqd___q_yXEtcSyRd__lufC",
        (void *)&zv_hook_Section_StringProtocol
    },
};

static const size_t kRebindingCount = sizeof(kRebindings) / sizeof(kRebindings[0]);

static bool is_target_app_image(const char *path) {
    if (!path) return false;
    if (strstr(path, ".app/") == NULL) return false;
    if (strstr(path, ".dylib") != NULL) return false;
    if (strstr(path, ".framework/") != NULL) return false;
    if (strstr(path, "LiveContainer.app/") != NULL) return false;
    // Match ZVStudio executable (e.g. .../ZVStudio.app/ZVStudio)
    const char *slash = strrchr(path, '/');
    if (!slash) return false;
    return strcmp(slash + 1, "ZVStudio") == 0;
}

static void rebind_section(
    const struct section_64 *sect,
    intptr_t slide,
    const struct nlist_64 *symtab,
    uint32_t nsyms,
    const char *strtab,
    const uint32_t *indirect_symtab,
    bool is_data_const
) {
    uint32_t *indirect_indices = (uint32_t *)indirect_symtab + sect->reserved1;
    void **bindings = (void **)((uintptr_t)slide + (uintptr_t)sect->addr);
    size_t count = (size_t)(sect->size / sizeof(void *));

    vm_address_t dirty_pages[32];
    size_t dirty_count = 0;

    for (size_t i = 0; i < count; i++) {
        uint32_t symtab_index = indirect_indices[i];
        if (symtab_index == INDIRECT_SYMBOL_ABS ||
            symtab_index == INDIRECT_SYMBOL_LOCAL ||
            symtab_index == (INDIRECT_SYMBOL_LOCAL | INDIRECT_SYMBOL_ABS) ||
            symtab_index >= nsyms) {
            continue;
        }

        uint32_t strx = symtab[symtab_index].n_un.n_strx;
        const char *sym_name = strtab + strx;

        for (size_t k = 0; k < kRebindingCount; k++) {
            if (strcmp(sym_name, kRebindings[k].symbol) != 0) {
                continue;
            }

            vm_address_t slot_addr = (vm_address_t)&bindings[i];
            vm_address_t page_addr = trunc_page(slot_addr);
            bool already_writable = false;
            for (size_t p = 0; p < dirty_count; p++) {
                if (dirty_pages[p] == page_addr) {
                    already_writable = true;
                    break;
                }
            }

            kern_return_t kr = KERN_SUCCESS;
            if (!already_writable) {
                kr = vm_protect(
                    mach_task_self(),
                    page_addr,
                    vm_page_size,
                    FALSE,
                    VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY
                );
                if (kr != KERN_SUCCESS) {
                    kr = vm_protect(
                        mach_task_self(),
                        page_addr,
                        vm_page_size,
                        FALSE,
                        VM_PROT_READ | VM_PROT_WRITE
                    );
                }
                if (kr == KERN_SUCCESS && dirty_count < 32) {
                    dirty_pages[dirty_count++] = page_addr;
                }
            }

            if (kr == KERN_SUCCESS) {
                bindings[i] = kRebindings[k].replacement;
            }
            break;
        }
    }

    if (is_data_const) {
        for (size_t p = 0; p < dirty_count; p++) {
            vm_protect(mach_task_self(), dirty_pages[p], vm_page_size, FALSE, VM_PROT_READ);
        }
    }
}

static void rebind_macho_image(const struct mach_header *mh, intptr_t slide) {
    if (!mh || mh->magic != MH_MAGIC_64) return;

    const struct mach_header_64 *mh64 = (const struct mach_header_64 *)mh;
    const struct segment_command_64 *linkedit_seg = NULL;
    const struct symtab_command *symtab_cmd = NULL;
    const struct dysymtab_command *dysymtab_cmd = NULL;

    uintptr_t cur = (uintptr_t)mh64 + sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < mh64->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)cur;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (strcmp(seg->segname, SEG_LINKEDIT) == 0) {
                linkedit_seg = seg;
            }
        } else if (lc->cmd == LC_SYMTAB) {
            symtab_cmd = (const struct symtab_command *)lc;
        } else if (lc->cmd == LC_DYSYMTAB) {
            dysymtab_cmd = (const struct dysymtab_command *)lc;
        }
        cur += lc->cmdsize;
    }

    if (!linkedit_seg || !symtab_cmd || !dysymtab_cmd || dysymtab_cmd->nindirectsyms == 0) {
        return;
    }

    uintptr_t linkedit_base = (uintptr_t)slide + (uintptr_t)linkedit_seg->vmaddr - (uintptr_t)linkedit_seg->fileoff;
    const struct nlist_64 *symtab = (const struct nlist_64 *)(linkedit_base + symtab_cmd->symoff);
    const char *strtab = (const char *)(linkedit_base + symtab_cmd->stroff);
    const uint32_t *indirect_symtab = (const uint32_t *)(linkedit_base + dysymtab_cmd->indirectsymoff);

    cur = (uintptr_t)mh64 + sizeof(struct mach_header_64);
    for (uint32_t i = 0; i < mh64->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)cur;
        if (lc->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            bool is_data_const = (strcmp(seg->segname, "__DATA_CONST") == 0);
            if (is_data_const || strcmp(seg->segname, SEG_DATA) == 0) {
                const struct section_64 *sects = (const struct section_64 *)(cur + sizeof(struct segment_command_64));
                for (uint32_t j = 0; j < seg->nsects; j++) {
                    uint32_t stype = sects[j].flags & SECTION_TYPE;
                    if (stype == S_NON_LAZY_SYMBOL_POINTERS || stype == S_LAZY_SYMBOL_POINTERS) {
                        rebind_section(
                            &sects[j],
                            slide,
                            symtab,
                            symtab_cmd->nsyms,
                            strtab,
                            indirect_symtab,
                            is_data_const
                        );
                    }
                }
            }
        }
        cur += lc->cmdsize;
    }
}

static void on_dyld_image_added(const struct mach_header *mh, intptr_t slide) {
    uint32_t count = _dyld_image_count();
    for (uint32_t i = 0; i < count; i++) {
        if (_dyld_get_image_header(i) == mh) {
            const char *name = _dyld_get_image_name(i);
            if (is_target_app_image(name)) {
                rebind_macho_image(mh, slide);
            }
            break;
        }
    }
}

__attribute__((constructor, used))
static void zv_studio_en_init(void) {
    zv_install_objc_hooks();
    _dyld_register_func_for_add_image(on_dyld_image_added);
}
