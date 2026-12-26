#include "BSRebind.h"

#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <mach/mach.h>
#include <string.h>
#include <dlfcn.h>
#include <stdint.h>

static bool bs_protect(void *address, size_t size, vm_prot_t prot) {
    vm_address_t page = (vm_address_t)address & ~(vm_page_size - 1);
    vm_size_t span = ((vm_address_t)address + size - page + vm_page_size - 1) & ~(vm_page_size - 1);
    return vm_protect(mach_task_self(), page, span, false, prot) == KERN_SUCCESS;
}

/* Nomes na symtab do Mach-O tem prefixo '_' (ex.: "_open"); os bindings sao
   registrados sem underscore ("open"). Comparar ignorando UM '_' inicial
   dos dois lados, senao nenhum hook casa e nada e patcheado. */
static bool bs_name_match(const char *a, const char *b) {
    if (a[0] == '_') a++;
    if (b[0] == '_') b++;
    return strcmp(a, b) == 0;
}

static int bs_rebind_image(const struct mach_header_64 *header, intptr_t slide,
                           BSBinding *bindings, int count) {
    const struct load_command *command = (const void *)(header + 1);
    const struct symtab_command *symtab = NULL;
    const struct dysymtab_command *dysymtab = NULL;
    const struct segment_command_64 *linkedit = NULL;
    int patched = 0;

    const uint8_t *cmds_end = (const uint8_t *)(header + 1) + header->sizeofcmds;
    for (uint32_t index = 0; index < header->ncmds; index++) {
        if ((const uint8_t *)command + sizeof(struct load_command) > cmds_end) break;
        if (command->cmdsize < sizeof(struct load_command) ||
            (const uint8_t *)command + command->cmdsize > cmds_end) break;
        if (command->cmd == LC_SYMTAB) symtab = (const void *)command;
        if (command->cmd == LC_DYSYMTAB) dysymtab = (const void *)command;
        if (command->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *segment = (const void *)command;
            if (strcmp(segment->segname, SEG_LINKEDIT) == 0) linkedit = segment;
        }
        command = (const void *)((const uint8_t *)command + command->cmdsize);
    }
    if (!symtab || !dysymtab || !linkedit) return 0;

    /* Validar todos os offsets contra o tamanho real do __LINKEDIT antes de ler. */
    {
        uint64_t le_size = linkedit->filesize;
        uint64_t sym_end = (uint64_t)symtab->symoff + (uint64_t)symtab->nsyms * sizeof(struct nlist_64);
        uint64_t ind_end = (uint64_t)dysymtab->indirectsymoff + (uint64_t)dysymtab->nindirectsyms * sizeof(uint32_t);
        if (symtab->symoff > le_size || sym_end > le_size || sym_end < symtab->symoff) return 0;
        if (symtab->stroff > le_size) return 0;
        if (dysymtab->indirectsymoff > le_size || ind_end > le_size || ind_end < dysymtab->indirectsymoff) return 0;
    }

    const intptr_t base = (intptr_t)(linkedit->vmaddr - linkedit->fileoff) + slide;
    const struct nlist_64 *symbols = (const void *)(base + symtab->symoff);
    const char *strings = (const void *)(base + symtab->stroff);
    const void *indirect = (const void *)(base + dysymtab->indirectsymoff);

    command = (const void *)(header + 1);
    for (uint32_t index = 0; index < header->ncmds; index++) {
        if ((const uint8_t *)command + sizeof(struct load_command) > cmds_end) break;
        if (command->cmdsize < sizeof(struct load_command) ||
            (const uint8_t *)command + command->cmdsize > cmds_end) break;
        if (command->cmd == LC_SEGMENT_64) {
            const struct segment_command_64 *segment = (const void *)command;
            const struct section_64 *sections = (const void *)(segment + 1);
            if ((const uint8_t *)sections + (size_t)segment->nsects * sizeof(struct section_64) > cmds_end) continue;
            for (uint32_t s = 0; s < segment->nsects; s++) {
                const struct section_64 *sect = &sections[s];
                bool lazy = (sect->flags & SECTION_TYPE) == S_LAZY_SYMBOL_POINTERS;
                bool nonlazy = (sect->flags & SECTION_TYPE) == S_NON_LAZY_SYMBOL_POINTERS;
                if (!lazy && !nonlazy) continue;
                if (sect->reserved1 >= dysymtab->nindirectsyms) continue;

                void **slots = (void **)(sect->addr + slide);
                const uint32_t *indices = (const uint32_t *)indirect + sect->reserved1;
                size_t slot_count = sect->size / sizeof(void *);
                size_t available = dysymtab->nindirectsyms - sect->reserved1;
                if (slot_count > available) slot_count = available;
                if (slot_count == 0) continue;

                /* Origem primeiro: resolver o endereco REAL via dlsym antes de
                   tocar no slot. Slots lazy nao-resolvidos contem o endereco
                   do stub do dyld; capturar isso como "original" faz todo hook
                   chamar o stub de volta (loop/recursao) e fechar na hora. */
                for (size_t slot = 0; slot < slot_count; slot++) {
                    uint32_t symbol_index = indices[slot];
                    if (symbol_index == INDIRECT_SYMBOL_LOCAL || symbol_index == INDIRECT_SYMBOL_ABS) continue;
                    if (symbol_index >= symtab->nsyms) continue;
                    uint32_t strx = symbols[symbol_index].n_un.n_strx;
                    if (strx >= symtab->strsize) continue;
                    const char *name = strings + strx;
                    for (int b = 0; b < count; b++) {
                        if (!bs_name_match(name, bindings[b].symbol)) continue;
                        if (bindings[b].original && !*bindings[b].original) {
                            /* dlsym no Darwin adiciona um '_' ao nome; bindings
                               registrados como "_dyld_*" virariam "__dyld_*"
                               e nunca resolveriam, deixando orig_* NULL. */
                            const char *dsym = bindings[b].symbol;
                            if (dsym[0] == '_') dsym++;
                            void *real = dlsym(RTLD_DEFAULT, dsym);
                            if (real) *bindings[b].original = real;
                        }
                    }
                }

                if (!bs_protect(slots, slot_count * sizeof(void *), VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY)) {
                    continue;
                }
                for (size_t slot = 0; slot < slot_count; slot++) {
                    uint32_t symbol_index = indices[slot];
                    if (symbol_index == INDIRECT_SYMBOL_LOCAL || symbol_index == INDIRECT_SYMBOL_ABS) {
                        continue;
                    }
                    if (symbol_index >= symtab->nsyms) continue;
                    uint32_t strx = symbols[symbol_index].n_un.n_strx;
                    if (strx >= symtab->strsize) continue;
                    const char *name = strings + strx;
                    for (int b = 0; b < count; b++) {
                        if (!bs_name_match(name, bindings[b].symbol)) continue;
                        slots[slot] = bindings[b].replacement;
                        patched++;
                    }
                }
                /* Restaurar exatamente o span alterado; nunca READ puro
                   (secoes non-lazy podem exigir READ|WRITE originais). */
                bs_protect(slots, slot_count * sizeof(void *), VM_PROT_READ | VM_PROT_WRITE);
            }
        }
        command = (const void *)((const uint8_t *)command + command->cmdsize);
    }
    return patched;
}

int bs_rebind_symbols(BSBinding *bindings, int count) {
    /* Nunca rebinda a propria imagem: evita que os stubs de _dyld_* do payload
       sejam trocados pelos hooks e que orig_* aponte para o proprio hook. */
    const struct mach_header *own_header = NULL;
    {
        Dl_info info;
        if (dladdr((void *)bs_rebind_symbols, &info) && info.dli_fbase) {
            own_header = (const struct mach_header *)info.dli_fbase;
        }
    }
    int total = 0;
    uint32_t images = _dyld_image_count();
    for (uint32_t index = 0; index < images; index++) {
        const struct mach_header *header = _dyld_get_image_header(index);
        if (!header || header->magic != MH_MAGIC_64) continue;
        if (own_header && header == own_header) continue;
        if (header->filetype != MH_EXECUTE && header->filetype != MH_DYLIB &&
            header->filetype != MH_BUNDLE) {
            continue;
        }
        total += bs_rebind_image((const struct mach_header_64 *)header,
                                 _dyld_get_image_vmaddr_slide(index), bindings, count);
    }
    return total;
}
