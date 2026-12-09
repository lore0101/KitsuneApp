from __future__ import annotations

import bisect
from dataclasses import dataclass, field
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .disassembler import FunctionRecord, InsnRecord, StaticProgram
    from .project_db import ProjectDB


NORETURN_FUNCS = {
    "exit", "_exit", "_Exit", "abort", "__stack_chk_fail", "__assert_fail",
    "__libc_fatal", "err", "errx", "verr", "verrx", "quick_exit",
    "pthread_exit", "__cxa_throw", "__cxa_bad_cast", "__cxa_call_unexpected",
}


@dataclass(slots=True)
class CfgInsnLine:
    static_addr: int
    display_addr: str
    mnemonic: str
    text: str
    target_addr: int | None = None
    branch_kind: str = "seq"
    is_patched: bool = False
    patch_enabled: bool = False


@dataclass(slots=True)
class CfgCLine:
    text: str
    addrs: tuple[int, ...] = ()


@dataclass(slots=True)
class CfgEdge:
    src_addr: int
    dst_addr: int
    kind: str  # "true" | "false" | "jmp"
    is_back_edge: bool = False
    points: list[tuple[float, float]] = field(default_factory=list)
    label_pos: tuple[float, float] | None = None


@dataclass
class CfgBlock:
    start_addr: int
    end_addr: int
    title: str
    insn_addrs: list[int] = field(default_factory=list)
    asm_lines: list[CfgInsnLine] = field(default_factory=list)
    c_lines: list[CfgCLine] = field(default_factory=list)
    layer: int = 0
    order_in_layer: int = 0
    x: float = 0.0
    y: float = 0.0
    width: float = 280.0
    height: float = 80.0
    is_entry: bool = False
    is_exit: bool = False


@dataclass
class FunctionCfg:
    func_addr: int
    func_name: str
    source: str  # "static" | "ghidra"
    mode: str    # "asm" | "asm_c" | "c"
    has_ghidra_blocks: bool = False
    has_ghidra_c: bool = False
    blocks: dict[int, CfgBlock] = field(default_factory=dict)
    edges: list[CfgEdge] = field(default_factory=list)
    addr_to_block: dict[int, int] = field(default_factory=dict)
    width: float = 0.0
    height: float = 0.0

    def find_block_for_addr(self, static_addr: int | None) -> CfgBlock | None:
        if static_addr is None:
            return None
        b_id = self.addr_to_block.get(static_addr)
        if b_id is not None:
            return self.blocks.get(b_id)
        for blk in self.blocks.values():
            if blk.start_addr <= static_addr <= blk.end_addr:
                return blk
        return None


class CfgBuilder:
    """
    Costruttore ibrido Static ELF + Ghidra BasicBlockModel per il Control Flow Graph (CFG),
    con layout gerarchico a livelli (Sugiyama-style) e routing ortogonale anti-collisione.
    Zero dipendenze esterne.
    """

    H_GAP = 56.0
    V_GAP = 68.0
    MARGIN_X = 96.0
    MARGIN_Y = 54.0

    @classmethod
    def build_for_function(
        cls,
        func_addr: int,
        static_prog: StaticProgram,
        project_db: ProjectDB | None = None,
        ghidra_func: dict | None = None,
        mode: str = "asm_c",
        pie_base: int = 0,
        ram_patches: dict[int, tuple[bytes, str]] | None = None,
        char_px: float = 7.6,
        line_px: float = 18.0,
    ) -> FunctionCfg | None:
        if static_prog is None:
            return None

        fn_rec = static_prog.functions_by_addr.get(func_addr)
        if fn_rec is None:
            fn_rec = static_prog.find_function_containing(func_addr)
        if fn_rec is None:
            return None

        fn_insns: list[InsnRecord] = [
            static_prog.insns_by_addr[a]
            for a in fn_rec.insn_addrs
            if a in static_prog.insns_by_addr
        ]
        if not fn_insns:
            return None
        fn_insns.sort(key=lambda i: i.addr)

        if mode not in ("asm", "asm_c", "c"):
            mode = "asm_c"

        disp_func_name = (
            project_db.display_func_name(fn_rec.orig_name, fn_rec.start_addr)
            if project_db is not None
            else fn_rec.orig_name
        )

        # 1. Costruisci partizione in Basic Blocks + Archi (Ghidra BasicBlockModel oppure Statico Nativo)
        blocks_map: dict[int, list[InsnRecord]] = {}
        raw_edges: list[tuple[int, int, str]] = []
        used_ghidra_blocks = False

        if ghidra_func and ghidra_func.get("blocks"):
            blocks_map, raw_edges, used_ghidra_blocks = cls._extract_from_ghidra_blocks(
                fn_insns, ghidra_func["blocks"]
            )

        if not used_ghidra_blocks or not blocks_map:
            blocks_map, raw_edges = cls._extract_static_blocks(fn_insns, static_prog)
            used_ghidra_blocks = False

        # 2. Costruisci oggetti CfgBlock, indicizza addr_to_block e formatta righe ASM
        patch_by_addr: dict[int, tuple[bool, str]] = {}
        if project_db is not None:
            for p in project_db.patches:
                patch_by_addr[p.static_addr] = (p.enabled, p.label)
        if ram_patches:
            for r_st_addr, (_rb, r_lbl) in ram_patches.items():
                patch_by_addr[r_st_addr] = (True, f"RAM: {r_lbl}")

        cfg_blocks: dict[int, CfgBlock] = {}
        addr_to_block: dict[int, int] = {}
        entry_addr = fn_insns[0].addr

        for b_start in sorted(blocks_map.keys()):
            b_insns = blocks_map[b_start]
            b_end = b_insns[-1].addr + max(0, b_insns[-1].size - 1)
            rt_start = hex(b_start + pie_base) if pie_base else hex(b_start)

            custom_lbl = project_db.labels_by_addr.get(b_start) if project_db else None
            if b_start == entry_addr:
                title = f"{disp_func_name}  [{rt_start}]"
            elif custom_lbl:
                title = f"{custom_lbl}  [{rt_start}]"
            else:
                title = f"loc_{b_start:x}  [{rt_start}]"

            asm_lines: list[CfgInsnLine] = []
            insn_addrs: list[int] = []
            for ins in b_insns:
                insn_addrs.append(ins.addr)
                addr_to_block[ins.addr] = b_start
                for byte_off in range(1, max(1, ins.size)):
                    addr_to_block[ins.addr + byte_off] = b_start

                disp_a = hex(ins.addr + pie_base) if pie_base else ins.addr_hex
                fmt_code = project_db.format_static_insn(ins) if project_db else ins.code
                is_patched = ins.addr in patch_by_addr
                p_enabled = False
                if is_patched:
                    p_enabled, p_lbl = patch_by_addr[ins.addr]
                    tag = "PATCH" if p_enabled else "PATCH OFF"
                    fmt_code = f"{fmt_code}  [{tag}: {p_lbl}]"

                asm_lines.append(
                    CfgInsnLine(
                        static_addr=ins.addr,
                        display_addr=disp_a,
                        mnemonic=ins.mnemonic,
                        text=fmt_code,
                        target_addr=ins.target_addr,
                        branch_kind=ins.branch_kind,
                        is_patched=is_patched,
                        patch_enabled=p_enabled,
                    )
                )

            is_exit = b_insns[-1].branch_kind == "ret"
            cfg_blocks[b_start] = CfgBlock(
                start_addr=b_start,
                end_addr=b_end,
                title=title,
                insn_addrs=insn_addrs,
                asm_lines=asm_lines,
                is_entry=(b_start == entry_addr),
                is_exit=is_exit,
            )

        # 3. Collega le righe C decompilate di Ghidra ai rispettivi Basic Blocks
        has_ghidra_c = False
        if ghidra_func and ghidra_func.get("lines"):
            has_ghidra_c = cls._attach_ghidra_c_lines(
                cfg_blocks, addr_to_block, ghidra_func["lines"], project_db
            )

        # Deduplica archi mantenendo ordine semantico
        seen_edges: set[tuple[int, int, str]] = set()
        cfg_edges: list[CfgEdge] = []
        out_count: dict[int, int] = {bid: 0 for bid in cfg_blocks}
        for src, dst, kind in raw_edges:
            if src not in cfg_blocks or dst not in cfg_blocks:
                continue
            key = (src, dst, kind)
            if key in seen_edges:
                continue
            seen_edges.add(key)
            cfg_edges.append(CfgEdge(src_addr=src, dst_addr=dst, kind=kind))
            out_count[src] = out_count.get(src, 0) + 1

        for bid, blk in cfg_blocks.items():
            if out_count.get(bid, 0) == 0:
                blk.is_exit = True

        source_kind = "ghidra" if (used_ghidra_blocks or has_ghidra_c) else "static"
        fcfg = FunctionCfg(
            func_addr=fn_rec.start_addr,
            func_name=disp_func_name,
            source=source_kind,
            mode=mode,
            has_ghidra_blocks=used_ghidra_blocks,
            has_ghidra_c=has_ghidra_c,
            blocks=cfg_blocks,
            edges=cfg_edges,
            addr_to_block=addr_to_block,
        )

        # 4. Calcola dimensioni, livelli gerarchici, coordinate (x, y) e routing delle frecce
        cls._layout_graph(fcfg, entry_addr=entry_addr, char_px=char_px, line_px=line_px)
        return fcfg

    @classmethod
    def _extract_from_ghidra_blocks(
        cls,
        fn_insns: list[InsnRecord],
        ghidra_blocks: list[dict],
    ) -> tuple[dict[int, list[InsnRecord]], list[tuple[int, int, str]], bool]:
        """Allinea i Basic Blocks esportati da Ghidra BasicBlockModel alle istruzioni reali dell'ELF."""
        insn_addrs = [ins.addr for ins in fn_insns]
        blocks_map: dict[int, list[InsnRecord]] = {}
        ghidra_ranges: list[tuple[int, int, int, list[dict]]] = []
        covered_insns: set[int] = set()

        sorted_gblks = sorted(
            ghidra_blocks,
            key=lambda b: int(b["start"], 16) if isinstance(b["start"], str) else int(b["start"]),
        )
        for gb in sorted_gblks:
            try:
                g_start = int(gb["start"], 16) if isinstance(gb["start"], str) else int(gb["start"])
                g_end = int(gb["end"], 16) if isinstance(gb["end"], str) else int(gb["end"])
            except (KeyError, ValueError, TypeError):
                continue
            lo = bisect.bisect_left(insn_addrs, g_start)
            hi = bisect.bisect_right(insn_addrs, g_end)
            sub = [ins for ins in fn_insns[lo:hi] if ins.addr not in covered_insns]
            if not sub:
                continue
            canon_start = sub[0].addr
            for ins in sub:
                covered_insns.add(ins.addr)
            blocks_map[canon_start] = sub
            ghidra_ranges.append((g_start, g_end, canon_start, gb.get("succs", [])))

        if not blocks_map:
            return {}, [], False

        # Se Ghidra ha lasciato fuori meno del 100% (es. padding o coda), copri eventuali istruzioni orfane
        orphan_run: list[InsnRecord] = []
        for ins in fn_insns:
            if ins.addr not in covered_insns:
                orphan_run.append(ins)
            else:
                if orphan_run:
                    blocks_map[orphan_run[0].addr] = list(orphan_run)
                    orphan_run.clear()
        if orphan_run:
            blocks_map[orphan_run[0].addr] = list(orphan_run)

        def _resolve_target_block(raw_to: int) -> int | None:
            if raw_to in blocks_map:
                return raw_to
            for g_start, g_end, canon_start, _ in ghidra_ranges:
                if g_start <= raw_to <= g_end:
                    return canon_start
            for c_start, b_ins in blocks_map.items():
                if b_ins[0].addr <= raw_to <= b_ins[-1].addr:
                    return c_start
            return None

        edges: list[tuple[int, int, str]] = []
        for _gs, _ge, canon_start, succs in ghidra_ranges:
            for s in succs:
                try:
                    to_val = int(s["to"], 16) if isinstance(s["to"], str) else int(s["to"])
                except (KeyError, ValueError, TypeError):
                    continue
                dst_canon = _resolve_target_block(to_val)
                if dst_canon is None:
                    continue
                kind = s.get("kind", "jmp")
                if kind not in ("true", "false", "jmp"):
                    kind = "jmp"
                edges.append((canon_start, dst_canon, kind))

        return blocks_map, edges, True

    @classmethod
    def _is_noreturn_call(cls, ins: InsnRecord, static_prog: StaticProgram) -> bool:
        if ins.branch_kind != "call":
            return False
        t_lbl = (ins.target_label or "").split("@")[0].lstrip("_")
        if ins.target_label and ins.target_label.split("@")[0] in NORETURN_FUNCS:
            return True
        if t_lbl in NORETURN_FUNCS:
            return True
        if ins.target_addr is not None:
            imp = static_prog.imports_by_plt.get(ins.target_addr)
            if imp and imp.name in NORETURN_FUNCS:
                return True
            fn = static_prog.functions_by_addr.get(ins.target_addr)
            if fn and fn.orig_name.split("@")[0] in NORETURN_FUNCS:
                return True
        return False

    @classmethod
    def _extract_static_blocks(
        cls,
        fn_insns: list[InsnRecord],
        static_prog: StaticProgram,
    ) -> tuple[dict[int, list[InsnRecord]], list[tuple[int, int, str]]]:
        """Partizionamento nativo istantaneo (< 2 ms) in Basic Blocks tramite leader analysis."""
        fn_insn_set = {ins.addr for ins in fn_insns}
        leaders: set[int] = {fn_insns[0].addr}

        for idx, ins in enumerate(fn_insns):
            nxt_in_fn = fn_insns[idx + 1].addr if idx + 1 < len(fn_insns) else None
            if ins.branch_kind in ("cond", "uncond"):
                if ins.target_addr is not None and ins.target_addr in fn_insn_set:
                    leaders.add(ins.target_addr)
                if nxt_in_fn is not None:
                    leaders.add(nxt_in_fn)
            elif ins.branch_kind == "ret" or ins.mnemonic in ("ud2", "hlt"):
                if nxt_in_fn is not None:
                    leaders.add(nxt_in_fn)
            elif cls._is_noreturn_call(ins, static_prog):
                if nxt_in_fn is not None:
                    leaders.add(nxt_in_fn)

        blocks_map: dict[int, list[InsnRecord]] = {}
        insn_to_block: dict[int, int] = {}
        cur_leader = fn_insns[0].addr
        cur_list: list[InsnRecord] = []

        for ins in fn_insns:
            if ins.addr in leaders and cur_list:
                blocks_map[cur_leader] = cur_list
                for bi in cur_list:
                    insn_to_block[bi.addr] = cur_leader
                cur_leader = ins.addr
                cur_list = [ins]
            else:
                if not cur_list:
                    cur_leader = ins.addr
                cur_list.append(ins)

        if cur_list:
            blocks_map[cur_leader] = cur_list
            for bi in cur_list:
                insn_to_block[bi.addr] = cur_leader

        ordered_starts = sorted(blocks_map.keys())
        next_block_after: dict[int, int] = {}
        for i in range(len(ordered_starts) - 1):
            next_block_after[ordered_starts[i]] = ordered_starts[i + 1]

        edges: list[tuple[int, int, str]] = []
        for b_start in ordered_starts:
            last = blocks_map[b_start][-1]
            fallthrough_blk = (
                insn_to_block.get(last.next_addr)
                if last.next_addr is not None
                else None
            )
            if fallthrough_blk is None:
                fallthrough_blk = next_block_after.get(b_start)
                # Verifica contiguità reale (evita falsi fallthrough attraverso buchi di dati)
                if fallthrough_blk is not None and last.addr + max(1, last.size) != fallthrough_blk:
                    fallthrough_blk = None

            if last.branch_kind == "cond":
                if last.target_addr is not None and last.target_addr in insn_to_block:
                    edges.append((b_start, insn_to_block[last.target_addr], "true"))
                if fallthrough_blk is not None:
                    edges.append((b_start, fallthrough_blk, "false"))
            elif last.branch_kind == "uncond":
                if last.target_addr is not None and last.target_addr in insn_to_block:
                    edges.append((b_start, insn_to_block[last.target_addr], "jmp"))
            elif last.branch_kind == "ret" or last.mnemonic in ("ud2", "hlt"):
                pass
            elif cls._is_noreturn_call(last, static_prog):
                pass
            else:
                if fallthrough_blk is not None:
                    edges.append((b_start, fallthrough_blk, "jmp"))

        return blocks_map, edges

    @classmethod
    def _attach_ghidra_c_lines(
        cls,
        cfg_blocks: dict[int, CfgBlock],
        addr_to_block: dict[int, int],
        ghidra_lines: list[dict],
        project_db: ProjectDB | None,
    ) -> bool:
        """Associa le istruzioni C decompilate da Ghidra ai Basic Blocks tramite i token address-mapped."""
        attached_any = False
        for idx, lo in enumerate(ghidra_lines):
            raw_t = (lo.get("t") or "").strip()
            if not raw_t:
                continue
            # Salta intestazione firma funzione (prima riga) e parentesi graffe isolate senza semantica
            if idx == 0 and "(" in raw_t and not lo.get("a"):
                continue
            if raw_t in ("{", "}"):
                continue

            mapped_addrs: list[int] = []
            block_votes: dict[int, int] = {}
            for a_hex in lo.get("a", []):
                try:
                    a_int = int(a_hex, 16) if isinstance(a_hex, str) else int(a_hex)
                except (ValueError, TypeError):
                    continue
                mapped_addrs.append(a_int)
                b_id = addr_to_block.get(a_int)
                if b_id is not None:
                    block_votes[b_id] = block_votes.get(b_id, 0) + 1

            if not block_votes:
                continue

            # Assegna la riga C al blocco con più token corrispondenti (a parità, il blocco con indirizzo maggiore/branch)
            best_bid = max(block_votes.keys(), key=lambda b: (block_votes[b], b))
            blk = cfg_blocks.get(best_bid)
            if blk is None:
                continue

            fmt_c = project_db.apply_to_c_code(raw_t) if project_db is not None else raw_t
            if len(fmt_c) > 84:
                fmt_c = fmt_c[:81] + "..."

            if blk.c_lines and blk.c_lines[-1].text == fmt_c:
                prev = blk.c_lines[-1]
                merged_a = tuple(dict.fromkeys((*prev.addrs, *mapped_addrs)))
                blk.c_lines[-1] = CfgCLine(text=fmt_c, addrs=merged_a)
            else:
                blk.c_lines.append(CfgCLine(text=fmt_c, addrs=tuple(dict.fromkeys(mapped_addrs))))
                attached_any = True

        return attached_any

    # ------------------------------------------------------------------
    # Layout Gerarchico a Livelli (Sugiyama) + Routing Frecce Ortogonali
    # ------------------------------------------------------------------
    @classmethod
    def _measure_block(cls, blk: CfgBlock, mode: str, char_px: float, line_px: float) -> None:
        header_h = line_px + 12.0
        pad_x = 22.0
        pad_y = 12.0

        max_chars = len(blk.title) + 4
        body_rows = 0

        show_c = mode in ("asm_c", "c") and bool(blk.c_lines)
        show_asm = mode in ("asm", "asm_c") or (mode == "c" and not blk.c_lines)

        if show_c:
            for cl in blk.c_lines:
                max_chars = max(max_chars, len(cl.text) + 4)
                body_rows += 1
            if show_asm:
                body_rows += 0.35  # Separatore sottile tra sezione C e ASM

        if show_asm:
            for al in blk.asm_lines:
                # "0x401150  " + codice
                row_len = len(al.display_addr) + 2 + len(al.text)
                max_chars = max(max_chars, min(row_len, 78))
                body_rows += 1

        body_rows = max(1, body_rows)
        blk.width = max(230.0, min(620.0, max_chars * char_px + pad_x))
        blk.height = header_h + body_rows * line_px + pad_y

    @classmethod
    def _layout_graph(
        cls,
        fcfg: FunctionCfg,
        entry_addr: int,
        char_px: float,
        line_px: float,
    ) -> None:
        blocks = fcfg.blocks
        if not blocks:
            return

        for blk in blocks.values():
            cls._measure_block(blk, fcfg.mode, char_px, line_px)

        ordered_ids = sorted(blocks.keys())
        out_adj: dict[int, list[CfgEdge]] = {bid: [] for bid in ordered_ids}
        for e in fcfg.edges:
            out_adj[e.src_addr].append(e)

        # Ordina archi uscenti in modo deterministico: false (sinistra), jmp (centro), true (destra)
        kind_rank = {"false": 0, "jmp": 1, "true": 2}
        for bid in ordered_ids:
            out_adj[bid].sort(key=lambda e: (kind_rank.get(e.kind, 1), e.dst_addr))

        # 1. Rilevamento cicli (Back-Edges) tramite DFS iterativa dall'entry block
        state: dict[int, int] = {}  # 0=unvisited, 1=visiting, 2=visited
        roots = [entry_addr] if entry_addr in blocks else []
        roots.extend(bid for bid in ordered_ids if bid != entry_addr)

        for root in roots:
            if state.get(root, 0) != 0:
                continue
            stack: list[tuple[int, int]] = [(root, 0)]
            state[root] = 1
            while stack:
                u, idx = stack[-1]
                adj_u = out_adj[u]
                if idx < len(adj_u):
                    stack[-1] = (u, idx + 1)
                    edge = adj_u[idx]
                    v = edge.dst_addr
                    v_st = state.get(v, 0)
                    if v_st == 1:
                        edge.is_back_edge = True
                    elif v_st == 0:
                        state[v] = 1
                        stack.append((v, 0))
                else:
                    state[u] = 2
                    stack.pop()

        # 2. Assegnazione livelli (longest-path sul DAG aciclico degli archi in avanti)
        fwd_out: dict[int, list[CfgEdge]] = {bid: [] for bid in ordered_ids}
        fwd_in: dict[int, list[CfgEdge]] = {bid: [] for bid in ordered_ids}
        in_deg: dict[int, int] = {bid: 0 for bid in ordered_ids}

        for e in fcfg.edges:
            if not e.is_back_edge:
                fwd_out[e.src_addr].append(e)
                fwd_in[e.dst_addr].append(e)
                in_deg[e.dst_addr] += 1

        layer_of: dict[int, int] = {bid: 0 for bid in ordered_ids}
        prev_by_addr: dict[int, int] = {}
        for i in range(1, len(ordered_ids)):
            prev_by_addr[ordered_ids[i]] = ordered_ids[i - 1]

        queue: list[int] = [bid for bid in ordered_ids if in_deg[bid] == 0]
        # Posiziona eventuali blocchi orfani (es. switch jump table senza xref statici) sotto il blocco precedente
        for bid in queue:
            if bid != entry_addr and bid in prev_by_addr:
                layer_of[bid] = layer_of[prev_by_addr[bid]] + 1

        q_idx = 0
        while q_idx < len(queue):
            u = queue[q_idx]
            q_idx += 1
            for e in fwd_out[u]:
                v = e.dst_addr
                if layer_of[u] + 1 > layer_of[v]:
                    layer_of[v] = layer_of[u] + 1
                in_deg[v] -= 1
                if in_deg[v] == 0:
                    queue.append(v)

        # Compatta eventuali salti di livello completamente vuoti
        used_layers = sorted(set(layer_of.values()))
        remap_layer = {old_l: new_i for new_i, old_l in enumerate(used_layers)}
        layers: list[list[int]] = [[] for _ in range(len(used_layers))]
        for bid in ordered_ids:
            nl = remap_layer[layer_of[bid]]
            blocks[bid].layer = nl
            layers[nl].append(bid)

        # 3. Ordinamento baricentrico orizzontale con bias FALSO (sinistra) / VERO (destra)
        bias_map = {"false": -0.38, "jmp": 0.0, "true": 0.38}
        for li, l_nodes in enumerate(layers):
            for oi, bid in enumerate(l_nodes):
                blocks[bid].order_in_layer = oi

        for _sweep in range(2):
            for li in range(1, len(layers)):
                scored: list[tuple[float, int, int]] = []
                for bid in layers[li]:
                    inc = fwd_in[bid]
                    if inc:
                        bary = sum(
                            blocks[e.src_addr].order_in_layer + bias_map.get(e.kind, 0.0)
                            for e in inc
                        ) / len(inc)
                    else:
                        bary = float(blocks[bid].order_in_layer)
                    scored.append((bary, bid, blocks[bid].order_in_layer))
                scored.sort(key=lambda t: (t[0], t[1]))
                layers[li] = [t[1] for t in scored]
                for oi, bid in enumerate(layers[li]):
                    blocks[bid].order_in_layer = oi

        # 4. Calcolo coordinate (x, y) centrate per livello + allineamento catene verticali
        cur_y = cls.MARGIN_Y
        for li, l_nodes in enumerate(layers):
            total_w = sum(blocks[bid].width for bid in l_nodes) + cls.H_GAP * max(0, len(l_nodes) - 1)
            cur_x = -total_w / 2.0
            max_h = 0.0
            for bid in l_nodes:
                blk = blocks[bid]
                blk.x = cur_x
                blk.y = cur_y
                cur_x += blk.width + cls.H_GAP
                if blk.height > max_h:
                    max_h = blk.height
            cur_y += max_h + cls.V_GAP

        # Allinea un nodo singolo nel proprio livello al centro del suo unico genitore quando possibile
        for li in range(1, len(layers)):
            if len(layers[li]) == 1:
                bid = layers[li][0]
                inc = fwd_in[bid]
                if len(inc) == 1:
                    p_blk = blocks[inc[0].src_addr]
                    if len(fwd_out[p_blk.start_addr]) == 1:
                        p_cx = p_blk.x + p_blk.width / 2.0
                        blocks[bid].x = p_cx - blocks[bid].width / 2.0

        # Normalizza X in modo che tutti i blocchi partano da MARGIN_X (lasciando spazio ai loop a sinistra)
        min_x = min(b.x for b in blocks.values())
        shift_x = cls.MARGIN_X - min_x
        for b in blocks.values():
            b.x += shift_x

        # 5. Routing ortogonale delle frecce (evitando ostacoli intermedi e separando corsie di loop)
        cls._route_edges(fcfg, layers)

        # Calcola bounding box complessiva del grafo (inclusi gli archi di loop laterali)
        max_x = max((b.x + b.width for b in blocks.values()), default=400.0)
        max_y = max((b.y + b.height for b in blocks.values()), default=300.0)
        min_px = min((b.x for b in blocks.values()), default=0.0)
        for e in fcfg.edges:
            for px, py in e.points:
                if px > max_x:
                    max_x = px
                if px < min_px:
                    min_px = px
                if py > max_y:
                    max_y = py

        if min_px < 24.0:
            extra_shift = 28.0 - min_px
            for b in blocks.values():
                b.x += extra_shift
            for e in fcfg.edges:
                e.points = [(px + extra_shift, py) for px, py in e.points]
                if e.label_pos is not None:
                    e.label_pos = (e.label_pos[0] + extra_shift, e.label_pos[1])
            max_x += extra_shift

        fcfg.width = max_x + cls.MARGIN_X
        fcfg.height = max_y + cls.MARGIN_Y

    @classmethod
    def _route_edges(cls, fcfg: FunctionCfg, layers: list[list[int]]) -> None:
        blocks = fcfg.blocks
        out_by_src: dict[int, list[CfgEdge]] = {bid: [] for bid in blocks}
        in_by_dst: dict[int, list[CfgEdge]] = {bid: [] for bid in blocks}
        for e in fcfg.edges:
            out_by_src[e.src_addr].append(e)
            in_by_dst[e.dst_addr].append(e)

        # Ordina porte uscenti da sinistra a destra: false -> jmp -> true
        kind_order = {"false": 0, "jmp": 1, "true": 2}
        out_port_x: dict[int, float] = {}
        for bid, elist in out_by_src.items():
            blk = blocks[bid]
            cx = blk.x + blk.width / 2.0
            elist.sort(key=lambda e: (kind_order.get(e.kind, 1), blocks[e.dst_addr].x))
            n = len(elist)
            if n == 1:
                e0 = elist[0]
                if e0.kind == "false":
                    out_port_x[id(e0)] = cx - min(24.0, blk.width * 0.16)
                elif e0.kind == "true":
                    out_port_x[id(e0)] = cx + min(24.0, blk.width * 0.16)
                else:
                    out_port_x[id(e0)] = cx
            else:
                span = min(blk.width * 0.52, 34.0 * (n - 1))
                start_x = cx - span / 2.0
                step = span / max(1, n - 1)
                for i, e in enumerate(elist):
                    out_port_x[id(e)] = start_x + i * step

        # Ordina porte entranti sul lato superiore del blocco destinazione in base alla X della sorgente
        in_port_x: dict[int, float] = {}
        for bid, elist in in_by_dst.items():
            blk = blocks[bid]
            cx = blk.x + blk.width / 2.0
            elist.sort(
                key=lambda e: (
                    -1 if e.is_back_edge else 0,
                    blocks[e.src_addr].x + blocks[e.src_addr].width / 2.0,
                )
            )
            n = len(elist)
            if n == 1:
                in_port_x[id(elist[0])] = cx
            else:
                span = min(blk.width * 0.56, 26.0 * (n - 1))
                start_x = cx - span / 2.0
                step = span / max(1, n - 1)
                for i, e in enumerate(elist):
                    in_port_x[id(e)] = start_x + i * step

        left_loop_lane = 0
        right_loop_lane = 0
        layer_gap_slot: dict[int, int] = {}

        for e in fcfg.edges:
            src = blocks[e.src_addr]
            dst = blocks[e.dst_addr]
            sx = out_port_x.get(id(e), src.x + src.width / 2.0)
            sy = src.y + src.height
            dx = in_port_x.get(id(e), dst.x + dst.width / 2.0)
            dy = dst.y

            if e.is_back_edge:
                lo_l = min(src.layer, dst.layer)
                hi_l = max(src.layer, dst.layer)
                spanned_blocks = [
                    blocks[bid]
                    for li in range(lo_l, hi_l + 1)
                    for bid in layers[li]
                ]
                min_bx = min(b.x for b in spanned_blocks)
                max_bx = max(b.x + b.width for b in spanned_blocks)

                # Scegli corsia sinistra o destra in base alla vicinanza della porta
                use_right = (sx - min_bx) > (max_bx - sx) and e.kind == "true"
                if use_right:
                    lane_x = max_bx + 30.0 + right_loop_lane * 18.0
                    right_loop_lane += 1
                else:
                    lane_x = min_bx - 30.0 - left_loop_lane * 18.0
                    left_loop_lane += 1

                drop_y = sy + 16.0 + (left_loop_lane + right_loop_lane) * 3.0
                top_y = dy - 20.0
                e.points = [
                    (sx, sy),
                    (sx, drop_y),
                    (lane_x, drop_y),
                    (lane_x, top_y),
                    (dx, top_y),
                    (dx, dy),
                ]
                if e.kind in ("true", "false"):
                    e.label_pos = (sx + (12.0 if e.kind == "true" else -12.0), sy + 11.0)
                continue

            # Arco in avanti (DAG)
            slot = layer_gap_slot.get(src.layer, 0)
            layer_gap_slot[src.layer] = slot + 1
            slot_offset = ((slot % 5) - 2) * 5.0

            if dst.layer <= src.layer + 1:
                mid_y = (sy + dy) / 2.0 + slot_offset
                if abs(sx - dx) < 2.0:
                    e.points = [(sx, sy), (dx, dy)]
                else:
                    e.points = [(sx, sy), (sx, mid_y), (dx, mid_y), (dx, dy)]
            else:
                # Salto multi-livello: verifica se la verticale dx interseca blocchi nei livelli intermedi
                inter_blocks = [
                    blocks[bid]
                    for li in range(src.layer + 1, dst.layer)
                    for bid in layers[li]
                ]
                colliding = [
                    b for b in inter_blocks
                    if (b.x - 12.0) <= dx <= (b.x + b.width + 12.0)
                ]
                if not colliding:
                    mid_y = sy + 24.0 + slot_offset
                    e.points = [(sx, sy), (sx, mid_y), (dx, mid_y), (dx, dy)]
                else:
                    if e.kind == "false" or sx <= (src.x + src.width / 2.0):
                        detour_x = min(b.x for b in colliding) - 24.0
                    else:
                        detour_x = max(b.x + b.width for b in colliding) + 24.0
                    y1 = sy + 20.0 + slot_offset
                    y2 = dy - 22.0
                    e.points = [
                        (sx, sy),
                        (sx, y1),
                        (detour_x, y1),
                        (detour_x, y2),
                        (dx, y2),
                        (dx, dy),
                    ]

            if e.kind in ("true", "false"):
                e.label_pos = (sx + (12.0 if e.kind == "true" else -12.0), sy + 12.0)
