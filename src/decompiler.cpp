#include "decompiler.hpp"
#include "offsets.hpp"

#include "Luau/Bytecode.h"
#include "Luau/BytecodeUtils.h"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstring>
#include <iomanip>
#include <set>
#include <sstream>
#include <unordered_map>

namespace alterror {
namespace {

bool read_u8(const std::string& bc, size_t& pos, uint8_t& out) noexcept {
    if (pos >= bc.size()) return false;
    out = static_cast<uint8_t>(bc[pos++]);
    return true;
}

bool read_u32(const std::string& bc, size_t& pos, uint32_t& out) noexcept {
    if (pos + 4 > bc.size()) return false;
    std::memcpy(&out, bc.data() + pos, 4);
    pos += 4;
    return true;
}

bool read_i32(const std::string& bc, size_t& pos, int32_t& out) noexcept {
    if (pos + 4 > bc.size()) return false;
    std::memcpy(&out, bc.data() + pos, 4);
    pos += 4;
    return true;
}

bool read_f32(const std::string& bc, size_t& pos, float& out) noexcept {
    if (pos + 4 > bc.size()) return false;
    std::memcpy(&out, bc.data() + pos, 4);
    pos += 4;
    return true;
}

bool read_f64(const std::string& bc, size_t& pos, double& out) noexcept {
    if (pos + 8 > bc.size()) return false;
    std::memcpy(&out, bc.data() + pos, 8);
    pos += 8;
    return true;
}

bool read_varint(const std::string& bc, size_t& pos, uint32_t& out) noexcept {
    uint32_t result = 0;
    uint32_t shift = 0;
    while (pos < bc.size() && shift < 35) {
        const uint8_t b = static_cast<uint8_t>(bc[pos++]);
        result |= static_cast<uint32_t>(b & 0x7fu) << shift;
        if ((b & 0x80u) == 0) {
            out = result;
            return true;
        }
        shift += 7;
    }
    return false;
}

bool skip_varint64(const std::string& bc, size_t& pos) noexcept {
    for (int i = 0; i < 10 && pos < bc.size(); ++i) {
        if ((static_cast<uint8_t>(bc[pos++]) & 0x80u) == 0) return true;
    }
    return false;
}

bool read_string_ref(const std::string& bc,
                     size_t& pos,
                     const std::vector<std::string>& strings,
                     std::string& out) {
    uint32_t idx = 0;
    if (!read_varint(bc, pos, idx)) return false;
    if (idx == 0) {
        out.clear();
        return true;
    }
    if (idx - 1 >= strings.size()) return false;
    out = strings[idx - 1];
    return true;
}

bool is_valid_ident(const std::string& s) noexcept {
    if (s.empty()) return false;
    if (!(std::isalpha(static_cast<unsigned char>(s[0])) || s[0] == '_')) return false;
    for (size_t i = 1; i < s.size(); ++i) {
        const unsigned char c = static_cast<unsigned char>(s[i]);
        if (!(std::isalnum(c) || c == '_')) return false;
    }
    static const char* kKeywords[] = {
        "and", "break", "do", "else", "elseif", "end", "false", "for",
        "function", "if", "in", "local", "nil", "not", "or", "repeat",
        "return", "then", "true", "until", "while",
    };
    for (const char* kw : kKeywords) {
        if (s == kw) return false;
    }
    return true;
}

std::string quote_lua_string(const std::string& s) {
    std::string out;
    out.reserve(s.size() + 2);
    out.push_back('"');
    for (unsigned char c : s) {
        switch (c) {
        case '\\': out += "\\\\"; break;
        case '"':  out += "\\\""; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        case '\a': out += "\\a"; break;
        case '\b': out += "\\b"; break;
        case '\f': out += "\\f"; break;
        case '\v': out += "\\v"; break;
        case '\0': out += "\\000"; break;
        default:
            if (c < 0x20 || c >= 0x7f) {
                char buf[8];
                std::snprintf(buf, sizeof(buf), "\\%03u", static_cast<unsigned>(c));
                out += buf;
            } else {
                out.push_back(static_cast<char>(c));
            }
            break;
        }
    }
    out.push_back('"');
    return out;
}

std::string format_number(double v) {
    if (std::isnan(v)) return "(0 / 0)";
    if (std::isinf(v)) return v < 0 ? "-math.huge" : "math.huge";
    if (v == 0.0) {
        return std::signbit(v) ? "-0" : "0";
    }
    double intpart = 0.0;
    if (std::modf(v, &intpart) == 0.0 && std::fabs(v) <= 9007199254740992.0) {
        std::ostringstream oss;
        oss << static_cast<int64_t>(intpart);
        return oss.str();
    }
    std::ostringstream oss;
    oss << std::setprecision(17) << v;
    return oss.str();
}

std::string format_constant(const DecompConstant& c) {
    switch (c.kind) {
    case DecompConstant::Kind::Nil:
        return "nil";
    case DecompConstant::Kind::Boolean:
        return c.bool_val ? "true" : "false";
    case DecompConstant::Kind::Number:
        return format_number(c.num_val);
    case DecompConstant::Kind::String:
        return quote_lua_string(c.str_val);
    case DecompConstant::Kind::Import: {
        if (c.import_path.empty()) return "nil";
        std::string res = c.import_path[0];
        for (size_t i = 1; i < c.import_path.size(); ++i) {
            if (is_valid_ident(c.import_path[i])) {
                res += "." + c.import_path[i];
            } else {
                res += "[" + quote_lua_string(c.import_path[i]) + "]";
            }
        }
        return res;
    }
    case DecompConstant::Kind::Vector: {
        std::ostringstream oss;
        oss << "Vector3.new(" << format_number(c.vec_val[0]) << ", "
            << format_number(c.vec_val[1]) << ", "
            << format_number(c.vec_val[2]) << ")";
        return oss.str();
    }
    case DecompConstant::Kind::Table:
    case DecompConstant::Kind::Closure:
        return "{}";
    }
    return "nil";
}

bool parse_proto_block(const std::string& bc,
                       size_t& pos,
                       uint8_t version,
                       uint8_t types_version,
                       bool decode_wire_opcodes,
                       const std::vector<std::string>& strings,
                       DecompProto& p,
                       std::string& err) {
    if (!read_u8(bc, pos, p.maxstacksize) ||
        !read_u8(bc, pos, p.numparams) ||
        !read_u8(bc, pos, p.numupvalues) ||
        !read_u8(bc, pos, p.is_vararg)) {
        err = "truncated proto header";
        return false;
    }

    if (version >= 4) {
        if (!read_u8(bc, pos, p.flags)) {
            err = "truncated proto flags";
            return false;
        }
        if (types_version >= 1) {
            uint32_t typesize = 0;
            if (!read_varint(bc, pos, typesize) || typesize > bc.size() - pos) {
                err = "invalid proto typeinfo";
                return false;
            }
            pos += typesize;
        }
    }

    uint32_t sizecode = 0;
    if (!read_varint(bc, pos, sizecode) || sizecode > (bc.size() - pos) / 4) {
        err = "invalid sizecode";
        return false;
    }
    p.code.resize(sizecode);
    for (uint32_t i = 0; i < sizecode; ++i) {
        if (!read_u32(bc, pos, p.code[i])) return false;
    }

    // Decode instruction headers (skip AUX words).
    for (uint32_t pc = 0; pc < sizecode;) {
        uint32_t insn = p.code[pc];
        uint8_t op = static_cast<uint8_t>(LUAU_INSN_OP(insn));
        if (decode_wire_opcodes) {
            op = static_cast<uint8_t>(
                (static_cast<uint32_t>(op) * rbx::offsets::script_bytecode::decode_key) & 0xffu);
            p.code[pc] = (insn & ~0xffu) | op;
        }
        if (op >= LOP__COUNT) {
            err = "invalid Luau opcode";
            return false;
        }
        const int step = Luau::getOpLength(static_cast<LuauOpcode>(op));
        pc += static_cast<uint32_t>(step > 0 ? step : 1);
    }

    uint32_t sizek = 0;
    if (!read_varint(bc, pos, sizek) || sizek > 1u << 22) {
        err = "invalid sizek";
        return false;
    }
    p.k.resize(sizek);

    for (uint32_t j = 0; j < sizek; ++j) {
        uint8_t ktag = 0;
        if (!read_u8(bc, pos, ktag)) return false;
        DecompConstant& c = p.k[j];
        switch (ktag) {
        case LBC_CONSTANT_NIL:
            c.kind = DecompConstant::Kind::Nil;
            break;
        case LBC_CONSTANT_BOOLEAN: {
            uint8_t b = 0;
            if (!read_u8(bc, pos, b)) return false;
            c.kind = DecompConstant::Kind::Boolean;
            c.bool_val = (b != 0);
            break;
        }
        case LBC_CONSTANT_NUMBER: {
            if (!read_f64(bc, pos, c.num_val)) return false;
            c.kind = DecompConstant::Kind::Number;
            break;
        }
        case LBC_CONSTANT_VECTOR: {
            float v[4] = {};
            for (int a = 0; a < 4; ++a) {
                if (!read_f32(bc, pos, v[a])) return false;
                c.vec_val[a] = static_cast<double>(v[a]);
            }
            c.kind = DecompConstant::Kind::Vector;
            break;
        }
        case LBC_CONSTANT_VECTORD: {
            for (int a = 0; a < 4; ++a) {
                if (!read_f64(bc, pos, c.vec_val[a])) return false;
            }
            c.kind = DecompConstant::Kind::Vector;
            break;
        }
        case LBC_CONSTANT_STRING: {
            c.kind = DecompConstant::Kind::String;
            if (!read_string_ref(bc, pos, strings, c.str_val)) return false;
            break;
        }
        case LBC_CONSTANT_IMPORT: {
            uint32_t iid = 0;
            if (!read_u32(bc, pos, iid)) return false;
            c.kind = DecompConstant::Kind::Import;
            const uint32_t count = iid >> 30;
            const uint32_t ids[3] = {
                (iid >> 20) & 0x3ffu,
                (iid >> 10) & 0x3ffu,
                iid & 0x3ffu,
            };
            for (uint32_t part = 0; part < count && part < 3; ++part) {
                if (ids[part] < p.k.size() && p.k[ids[part]].kind == DecompConstant::Kind::String) {
                    c.import_path.push_back(p.k[ids[part]].str_val);
                }
            }
            break;
        }
        case LBC_CONSTANT_TABLE: {
            uint32_t keys = 0;
            if (!read_varint(bc, pos, keys)) return false;
            c.kind = DecompConstant::Kind::Table;
            for (uint32_t i = 0; i < keys; ++i) {
                uint32_t key = 0;
                if (!read_varint(bc, pos, key)) return false;
                c.table_keys.push_back(key);
            }
            break;
        }
        case LBC_CONSTANT_TABLE_WITH_CONSTANTS: {
            uint32_t keys = 0;
            if (!read_varint(bc, pos, keys)) return false;
            c.kind = DecompConstant::Kind::Table;
            for (uint32_t i = 0; i < keys; ++i) {
                uint32_t key = 0;
                int32_t val_idx = -1;
                if (!read_varint(bc, pos, key) || !read_i32(bc, pos, val_idx)) return false;
                c.table_keys.push_back(key);
                c.table_vals.push_back(static_cast<uint32_t>(val_idx));
            }
            break;
        }
        case LBC_CONSTANT_CLOSURE: {
            uint32_t fid = 0;
            if (!read_varint(bc, pos, fid)) return false;
            c.kind = DecompConstant::Kind::Closure;
            c.closure_proto_idx = fid;
            break;
        }
        case LBC_CONSTANT_INTEGER_DEPRECATED: {
            int32_t lo = 0, hi = 0;
            if (!read_i32(bc, pos, lo) || !read_i32(bc, pos, hi)) return false;
            const int64_t iv = (static_cast<int64_t>(hi) << 32) | static_cast<uint32_t>(lo);
            c.kind = DecompConstant::Kind::Number;
            c.num_val = static_cast<double>(iv);
            break;
        }
        case LBC_CONSTANT_CLASS_SHAPE: {
            uint32_t cnid = 0, num_props = 0, num_methods = 0;
            uint8_t priv_f = 0, priv_m = 0;
            if (!read_varint(bc, pos, cnid) ||
                !read_u8(bc, pos, priv_f) ||
                !read_u8(bc, pos, priv_m) ||
                !read_varint(bc, pos, num_props) ||
                !read_varint(bc, pos, num_methods)) {
                return false;
            }
            const uint32_t total_pub =
                (num_props - priv_f) + (num_methods - priv_m);
            for (uint32_t i = 0; i < total_pub; ++i) {
                uint32_t mid = 0;
                if (!read_varint(bc, pos, mid)) return false;
            }
            c.kind = DecompConstant::Kind::Table;
            break;
        }
        default:
            err = "unsupported constant kind";
            return false;
        }
    }

    uint32_t sizep = 0;
    if (!read_varint(bc, pos, sizep)) return false;
    p.child_protos.resize(sizep);
    for (uint32_t i = 0; i < sizep; ++i) {
        if (!read_varint(bc, pos, p.child_protos[i])) return false;
    }

    uint32_t linedef = 0;
    if (!read_varint(bc, pos, linedef)) return false;
    p.linedefined = static_cast<int32_t>(linedef);

    if (!read_string_ref(bc, pos, strings, p.debugname)) return false;

    uint8_t lineinfo = 0;
    if (!read_u8(bc, pos, lineinfo)) return false;
    if (lineinfo) {
        uint8_t gap = 0;
        if (!read_u8(bc, pos, gap)) return false;
        const size_t intervals = sizecode > 0 ? ((sizecode - 1) >> gap) + 1 : 0;
        const size_t skip = sizecode + intervals * 4;
        if (skip > bc.size() - pos) return false;
        pos += skip;
    }

    uint8_t debuginfo = 0;
    if (!read_u8(bc, pos, debuginfo)) return false;
    if (debuginfo) {
        uint32_t sizeloc = 0;
        if (!read_varint(bc, pos, sizeloc)) return false;
        for (uint32_t j = 0; j < sizeloc; ++j) {
            std::string vn;
            uint32_t spc = 0, epc = 0;
            uint8_t reg = 0;
            if (!read_string_ref(bc, pos, strings, vn) ||
                !read_varint(bc, pos, spc) ||
                !read_varint(bc, pos, epc) ||
                !read_u8(bc, pos, reg)) {
                return false;
            }
        }
        uint32_t sizeups = 0;
        if (!read_varint(bc, pos, sizeups)) return false;
        p.upvalue_names.resize(sizeups);
        for (uint32_t j = 0; j < sizeups; ++j) {
            if (!read_string_ref(bc, pos, strings, p.upvalue_names[j])) return false;
        }
    }

    if (version >= 11 && pos < bc.size()) {
        uint32_t fbsize = 0;
        if (!read_varint(bc, pos, fbsize)) return false;
        for (uint32_t j = 0; j < fbsize; ++j) {
            uint8_t st = 0;
            uint32_t arg = 0;
            if (!read_u8(bc, pos, st) || !read_varint(bc, pos, arg)) return false;
        }
    }

    if (version >= 12 && (p.flags & LPF_INLINABLE) != 0 && pos < bc.size()) {
        if (!skip_varint64(bc, pos)) return false;
    }

    return true;
}

// ---------------------------------------------------------------------------
// Structured Function Decompiler
// ---------------------------------------------------------------------------

struct ExprVal {
    std::string text;
    int precedence = 100; // higher binds tighter: 100 atom, 80 ^, 75 unary, 70 */, 60 +-, 50 .., 40 cmp, 30 and, 20 or
    bool is_pure = false; // side-effect-free expression safe to defer/inline
    bool depends_heap = false; // reads globals, tables, or upvalues
};

std::string wrap_prec(const ExprVal& e, int min_prec) {
    if (e.precedence < min_prec) {
        return "(" + e.text + ")";
    }
    return e.text;
}

bool is_conditional_jump(LuauOpcode op) noexcept {
    switch (op) {
    case LOP_JUMPIF:
    case LOP_JUMPIFNOT:
    case LOP_JUMPIFEQ:
    case LOP_JUMPIFLE:
    case LOP_JUMPIFLT:
    case LOP_JUMPIFNOTEQ:
    case LOP_JUMPIFNOTLE:
    case LOP_JUMPIFNOTLT:
    case LOP_JUMPXEQKNIL:
    case LOP_JUMPXEQKB:
    case LOP_JUMPXEQKN:
    case LOP_JUMPXEQKS:
        return true;
    default:
        return false;
    }
}

bool is_jump_op(LuauOpcode op) noexcept {
    return op == LOP_JUMP || op == LOP_JUMPBACK || op == LOP_JUMPX || is_conditional_jump(op);
}

int32_t get_jump_offset(LuauOpcode op, uint32_t insn) noexcept {
    if (op == LOP_JUMPX) return LUAU_INSN_E(insn);
    return LUAU_INSN_D(insn);
}

struct ProtoDecompiler {
    const DecompModule& mod;
    const DecompProto& p;
    std::vector<uint32_t> insn_pcs;
    std::vector<int> pc_to_slot;
    int indent = 0;
    int next_tmp_id = 1;
    std::vector<std::string> upval_overrides;

    struct WhileLoopInfo {
        uint32_t cond_pc = 0;
        uint32_t jumpback_pc = 0;
        uint32_t exit_pc = 0;
    };
    std::unordered_map<uint32_t, WhileLoopInfo> while_preambles;

    struct RegSlot {
        std::string local_name; // non-empty once declared as a Luau `local`
        bool declared = false;
        ExprVal pending;
        bool has_pending = false;
        bool is_method_self = false; // set by NAMECALL on R[A+1]
        std::string method_obj;
        std::string method_name;
    };

    std::vector<RegSlot> regs;
    std::vector<std::string> lines;
    std::set<uint32_t> block_targets;
    int last_multret_reg = -1;

    ProtoDecompiler(const DecompModule& m,
                    const DecompProto& proto,
                    int ind,
                    std::vector<std::string> upvals = {})
        : mod(m), p(proto), indent(ind), upval_overrides(std::move(upvals)) {
        const size_t max_r = std::max<size_t>(proto.maxstacksize, proto.numparams) + 16;
        regs.resize(max_r);
        pc_to_slot.assign(p.code.size(), -1);
        for (uint32_t pc = 0; pc < p.code.size();) {
            pc_to_slot[pc] = static_cast<int>(insn_pcs.size());
            insn_pcs.push_back(pc);
            const LuauOpcode op = static_cast<LuauOpcode>(LUAU_INSN_OP(p.code[pc]));
            const int len = Luau::getOpLength(op);
            pc += static_cast<uint32_t>(len > 0 ? len : 1);
        }
        // Mark branch targets & detect while-loop preambles (where JUMPBACK jumps before cond_pc).
        for (size_t si = 0; si < insn_pcs.size(); ++si) {
            const uint32_t pc = insn_pcs[si];
            const uint32_t insn = p.code[pc];
            const LuauOpcode op = static_cast<LuauOpcode>(LUAU_INSN_OP(insn));
            if (is_jump_op(op) || op == LOP_FORNPREP || op == LOP_FORGPREP ||
                op == LOP_FORGPREP_INEXT || op == LOP_FORGPREP_NEXT) {
                const int32_t off = (op == LOP_JUMPX) ? LUAU_INSN_E(insn) : LUAU_INSN_D(insn);
                const int64_t tgt = static_cast<int64_t>(pc) + 1 + off;
                if (tgt >= 0 && tgt < static_cast<int64_t>(p.code.size())) {
                    block_targets.insert(static_cast<uint32_t>(tgt));
                }
                if (is_conditional_jump(op) && tgt > static_cast<int64_t>(pc) &&
                    tgt <= static_cast<int64_t>(p.code.size())) {
                    const int exit_slot = (tgt < static_cast<int64_t>(p.code.size()))
                                              ? pc_to_slot[static_cast<size_t>(tgt)]
                                              : static_cast<int>(insn_pcs.size());
                    if (exit_slot > static_cast<int>(si) + 1) {
                        const uint32_t back_pc = insn_pcs[static_cast<size_t>(exit_slot - 1)];
                        const uint32_t back_insn = p.code[back_pc];
                        const LuauOpcode back_op = static_cast<LuauOpcode>(LUAU_INSN_OP(back_insn));
                        if (back_op == LOP_JUMPBACK || back_op == LOP_JUMP || back_op == LOP_JUMPX) {
                            const int64_t back_tgt =
                                static_cast<int64_t>(back_pc) + 1 + get_jump_offset(back_op, back_insn);
                            if (back_tgt >= 0 && back_tgt < static_cast<int64_t>(pc)) {
                                const uint32_t hdr = static_cast<uint32_t>(back_tgt);
                                if (while_preambles.find(hdr) == while_preambles.end()) {
                                    while_preambles[hdr] = {pc, back_pc, static_cast<uint32_t>(tgt)};
                                }
                            }
                        }
                    }
                }
            }
        }
        // Pre-name parameter registers.
        for (uint8_t i = 0; i < p.numparams; ++i) {
            regs[i].declared = true;
            regs[i].local_name = "p" + std::to_string(i + 1);
        }
    }

    void emit(const std::string& line) {
        std::string pad(static_cast<size_t>(std::max(0, indent)) * 4, ' ');
        lines.push_back(pad + line);
    }

    std::string const_str_at(uint32_t idx) const {
        if (idx < p.k.size()) {
            if (p.k[idx].kind == DecompConstant::Kind::String) {
                return p.k[idx].str_val;
            }
        }
        return "";
    }

    std::string const_expr_at(uint32_t idx) const {
        if (idx < p.k.size()) {
            return format_constant(p.k[idx]);
        }
        return "nil";
    }

    std::string upval_name(uint8_t idx) const {
        if (idx < upval_overrides.size() && !upval_overrides[idx].empty()) {
            return upval_overrides[idx];
        }
        if (idx < p.upvalue_names.size() && is_valid_ident(p.upvalue_names[idx])) {
            return p.upvalue_names[idx];
        }
        return "upval" + std::to_string(idx + 1);
    }

    std::string ensure_local_name(uint8_t r) {
        if (r >= regs.size()) regs.resize(r + 16);
        if (!regs[r].declared) {
            regs[r].declared = true;
            regs[r].local_name = "v" + std::to_string(next_tmp_id++);
            emit("local " + regs[r].local_name);
        }
        return regs[r].local_name;
    }

    void materialize_reg(uint8_t r) {
        if (r >= regs.size()) return;
        if (!regs[r].has_pending) return;
        const std::string expr = regs[r].pending.text;
        regs[r].has_pending = false;
        if (!regs[r].declared) {
            regs[r].declared = true;
            regs[r].local_name = "v" + std::to_string(next_tmp_id++);
            emit("local " + regs[r].local_name + " = " + expr);
        } else {
            emit(regs[r].local_name + " = " + expr);
        }
    }

    void materialize_heap_dependent() {
        for (size_t r = 0; r < regs.size(); ++r) {
            if (regs[r].has_pending && regs[r].pending.depends_heap) {
                materialize_reg(static_cast<uint8_t>(r));
            }
        }
    }

    void materialize_all_pending() {
        for (size_t r = 0; r < regs.size(); ++r) {
            if (regs[r].has_pending) {
                materialize_reg(static_cast<uint8_t>(r));
            }
        }
    }

    ExprVal read_expr(uint8_t r) {
        if (r >= regs.size()) return {"nil", 100, true, false};
        if (regs[r].has_pending) {
            return regs[r].pending;
        }
        if (regs[r].declared) {
            return {regs[r].local_name, 100, true, false};
        }
        return {"nil", 100, true, false};
    }

    void write_reg(uint8_t r, const ExprVal& val) {
        if (r >= regs.size()) regs.resize(r + 16);
        regs[r].is_method_self = false;
        // Materialize any other pending register whose text references local_name before overwriting it.
        if (regs[r].declared && !regs[r].local_name.empty()) {
            const std::string& nm = regs[r].local_name;
            for (size_t o = 0; o < regs.size(); ++o) {
                if (o != r && regs[o].has_pending &&
                    regs[o].pending.text.find(nm) != std::string::npos) {
                    materialize_reg(static_cast<uint8_t>(o));
                }
            }
        }
        regs[r].pending = val;
        regs[r].has_pending = true;
    }

    void write_reg_stmt(uint8_t r, const std::string& rhs_text) {
        if (r >= regs.size()) regs.resize(r + 16);
        regs[r].has_pending = false;
        regs[r].is_method_self = false;
        if (!regs[r].declared) {
            regs[r].declared = true;
            regs[r].local_name = "v" + std::to_string(next_tmp_id++);
            emit("local " + regs[r].local_name + " = " + rhs_text);
        } else {
            emit(regs[r].local_name + " = " + rhs_text);
        }
    }

    std::string field_access(const ExprVal& tbl, const std::string& key) {
        const std::string base = wrap_prec(tbl, 90);
        if (is_valid_ident(key)) {
            return base + "." + key;
        }
        return base + "[" + quote_lua_string(key) + "]";
    }

    ExprVal cond_for_jump(uint32_t pc, bool want_true_to_follow_jump) {
        const uint32_t insn = p.code[pc];
        const LuauOpcode op = static_cast<LuauOpcode>(LUAU_INSN_OP(insn));
        const uint8_t A = LUAU_INSN_A(insn);
        const uint32_t aux = (pc + 1 < p.code.size()) ? p.code[pc + 1] : 0;

        auto cmp_expr = [&](const char* true_op, const char* false_op, bool swap = false) -> ExprVal {
            ExprVal lhs = read_expr(A);
            ExprVal rhs = read_expr(static_cast<uint8_t>(aux & 0xffu));
            if (swap) std::swap(lhs, rhs);
            const char* sym = want_true_to_follow_jump ? true_op : false_op;
            return {wrap_prec(lhs, 45) + " " + sym + " " + wrap_prec(rhs, 45), 40, true, false};
        };

        switch (op) {
        case LOP_JUMPIF: {
            ExprVal v = read_expr(A);
            if (want_true_to_follow_jump) return v;
            return {"not " + wrap_prec(v, 76), 75, true, false};
        }
        case LOP_JUMPIFNOT: {
            ExprVal v = read_expr(A);
            if (!want_true_to_follow_jump) return v;
            return {"not " + wrap_prec(v, 76), 75, true, false};
        }
        case LOP_JUMPIFEQ:
            return cmp_expr("==", "~=");
        case LOP_JUMPIFNOTEQ:
            return cmp_expr("~=", "==");
        case LOP_JUMPIFLT:
            return cmp_expr("<", ">=");
        case LOP_JUMPIFNOTLT:
            return cmp_expr(">=", "<");
        case LOP_JUMPIFLE:
            return cmp_expr("<=", ">");
        case LOP_JUMPIFNOTLE:
            return cmp_expr(">", "<=");
        case LOP_JUMPXEQKNIL: {
            const bool is_not = LUAU_INSN_AUX_NOT(aux) != 0;
            const bool eq_nil = want_true_to_follow_jump ? !is_not : is_not;
            ExprVal lhs = read_expr(A);
            return {wrap_prec(lhs, 45) + (eq_nil ? " == nil" : " ~= nil"), 40, true, false};
        }
        case LOP_JUMPXEQKB: {
            const bool is_not = LUAU_INSN_AUX_NOT(aux) != 0;
            const bool bval = LUAU_INSN_AUX_KB(aux) != 0;
            const bool eq_b = want_true_to_follow_jump ? !is_not : is_not;
            ExprVal lhs = read_expr(A);
            return {wrap_prec(lhs, 45) + (eq_b ? " == " : " ~= ") + (bval ? "true" : "false"), 40, true, false};
        }
        case LOP_JUMPXEQKN:
        case LOP_JUMPXEQKS: {
            const bool is_not = LUAU_INSN_AUX_NOT(aux) != 0;
            const uint32_t kidx = LUAU_INSN_AUX_KV(aux);
            const bool eq_k = want_true_to_follow_jump ? !is_not : is_not;
            ExprVal lhs = read_expr(A);
            return {wrap_prec(lhs, 45) + (eq_k ? " == " : " ~= ") + const_expr_at(kidx), 40, true, false};
        }
        default:
            return {"true", 100, true, false};
        }
    }

    std::string decompile_child_closure(uint32_t child_idx, uint32_t& out_skip_captures, uint32_t pc_after_newclosure) {
        out_skip_captures = 0;
        std::vector<std::string> caps;
        while (pc_after_newclosure + out_skip_captures < p.code.size()) {
            const uint32_t ci = p.code[pc_after_newclosure + out_skip_captures];
            if (static_cast<LuauOpcode>(LUAU_INSN_OP(ci)) != LOP_CAPTURE) break;
            const uint8_t cap_type = LUAU_INSN_A(ci);
            const uint8_t cap_src = LUAU_INSN_B(ci);
            if (cap_type == LCT_UPVAL) {
                caps.push_back(upval_name(cap_src));
            } else {
                // Ensure captured local is materialized as a named Lua variable before closure creation.
                materialize_reg(cap_src);
                caps.push_back(ensure_local_name(cap_src));
            }
            ++out_skip_captures;
        }
        if (child_idx >= mod.protos.size()) {
            return "function() end";
        }
        ProtoDecompiler sub(mod, mod.protos[child_idx], indent, std::move(caps));
        return sub.render_anonymous();
    }

    std::string render_anonymous() {
        std::ostringstream oss;
        oss << "function(";
        for (uint8_t i = 0; i < p.numparams; ++i) {
            if (i > 0) oss << ", ";
            oss << "p" << static_cast<int>(i + 1);
        }
        if (p.is_vararg) {
            if (p.numparams > 0) oss << ", ";
            oss << "...";
        }
        oss << ")\n";
        indent++;
        decompile_range(0, static_cast<uint32_t>(p.code.size()), -1, 0);
        indent--;
        for (const auto& l : lines) {
            oss << l << "\n";
        }
        std::string pad(static_cast<size_t>(std::max(0, indent)) * 4, ' ');
        oss << pad << "end";
        return oss.str();
    }

    std::string render_top_level() {
        decompile_range(0, static_cast<uint32_t>(p.code.size()), -1, 0);
        std::ostringstream oss;
        if (p.numparams > 0 || p.is_vararg) {
            oss << "return function(";
            for (uint8_t i = 0; i < p.numparams; ++i) {
                if (i > 0) oss << ", ";
                oss << "p" << static_cast<int>(i + 1);
            }
            if (p.is_vararg) {
                if (p.numparams > 0) oss << ", ";
                oss << "...";
            }
            oss << ")\n";
            for (const auto& l : lines) {
                oss << "    " << l << "\n";
            }
            oss << "end\n";
        } else {
            for (const auto& l : lines) {
                oss << l << "\n";
            }
        }
        return oss.str();
    }

    // Finds the slot after `pc`.
    int next_pc_after(uint32_t pc) const {
        if (pc >= p.code.size()) return static_cast<int>(p.code.size());
        const LuauOpcode op = static_cast<LuauOpcode>(LUAU_INSN_OP(p.code[pc]));
        const int len = Luau::getOpLength(op);
        return static_cast<int>(pc) + (len > 0 ? len : 1);
    }

    // Check for Luau's `LOADB r, 0, +1; LOADB r, 1, 0` comparison-value idiom at target_pc.
    bool is_bool_load_pair(uint32_t target_pc, uint8_t& out_reg, int32_t& out_after_pc) const {
        if (target_pc + 1 >= p.code.size()) return false;
        const uint32_t i0 = p.code[target_pc];
        const uint32_t i1 = p.code[target_pc + 1];
        if (LUAU_INSN_OP(i0) == LOP_LOADB && LUAU_INSN_OP(i1) == LOP_LOADB &&
            LUAU_INSN_A(i0) == LUAU_INSN_A(i1) && LUAU_INSN_C(i0) == 1 && LUAU_INSN_C(i1) == 0) {
            out_reg = LUAU_INSN_A(i0);
            out_after_pc = static_cast<int32_t>(target_pc + 2);
            return true;
        }
        return false;
    }

    // Decompiles instruction range [start_pc, end_pc).
    // If inside a loop, break_pc is the exit target PC, loop_start_pc is loop header.
    void decompile_range(uint32_t start_pc, uint32_t end_pc, int32_t break_pc, uint32_t loop_start_pc) {
        uint32_t pc = start_pc;
        while (pc < end_pc && pc < p.code.size()) {
            const uint32_t insn = p.code[pc];
            const LuauOpcode op = static_cast<LuauOpcode>(LUAU_INSN_OP(insn));
            const int step = std::max(1, Luau::getOpLength(op));
            const uint32_t aux = (step >= 2 && pc + 1 < p.code.size()) ? p.code[pc + 1] : 0;
            const uint8_t A = LUAU_INSN_A(insn);
            const uint8_t B = LUAU_INSN_B(insn);
            const uint8_t C = LUAU_INSN_C(insn);
            const int32_t D = LUAU_INSN_D(insn);

            if (block_targets.count(pc) && pc != start_pc) {
                materialize_all_pending();
            }

            auto wit = while_preambles.find(pc);
            if (wit != while_preambles.end() && wit->second.cond_pc > pc && wit->second.exit_pc <= end_pc) {
                const WhileLoopInfo wl = wit->second;
                while_preambles.erase(wit);
                materialize_all_pending();
                emit("while true do");
                indent++;
                decompile_range(pc, wl.cond_pc, static_cast<int32_t>(wl.exit_pc), pc);
                ExprVal brk_cond = cond_for_jump(wl.cond_pc, true);
                materialize_all_pending();
                emit("if " + brk_cond.text + " then");
                indent++;
                emit("break");
                indent--;
                emit("end");
                const uint32_t cond_step = static_cast<uint32_t>(next_pc_after(wl.cond_pc));
                decompile_range(cond_step, wl.jumpback_pc, static_cast<int32_t>(wl.exit_pc), pc);
                materialize_all_pending();
                indent--;
                emit("end");
                pc = wl.exit_pc;
                continue;
            }

            switch (op) {
            case LOP_NOP:
            case LOP_BREAK:
            case LOP_NATIVECALL:
            case LOP_PREPVARARGS:
            case LOP_CLOSEUPVALS:
            case LOP_COVERAGE:
            case LOP_FASTCALL:
            case LOP_FASTCALL1:
            case LOP_FASTCALL2:
            case LOP_FASTCALL2K:
            case LOP_FASTCALL3:
            case LOP_FASTPCALL:
                pc += static_cast<uint32_t>(step);
                continue;

            case LOP_LOADNIL:
                write_reg(A, {"nil", 100, true, false});
                break;

            case LOP_LOADB:
                write_reg(A, {B ? "true" : "false", 100, true, false});
                if (C > 0) {
                    pc += static_cast<uint32_t>(step + C);
                    continue;
                }
                break;

            case LOP_LOADN:
                write_reg(A, {std::to_string(D), 100, true, false});
                break;

            case LOP_LOADK:
                write_reg(A, {const_expr_at(static_cast<uint32_t>(D)), 100, true, false});
                break;

            case LOP_LOADKX:
                write_reg(A, {const_expr_at(aux), 100, true, false});
                break;

            case LOP_MOVE: {
                ExprVal src = read_expr(B);
                write_reg(A, src);
                break;
            }

            case LOP_GETGLOBAL: {
                std::string key = const_str_at(aux);
                write_reg(A, {is_valid_ident(key) ? key : "_G[" + quote_lua_string(key) + "]", 100, true, true});
                break;
            }

            case LOP_SETGLOBAL: {
                ExprVal val = read_expr(A);
                materialize_heap_dependent();
                std::string key = const_str_at(aux);
                emit((is_valid_ident(key) ? key : "_G[" + quote_lua_string(key) + "]") + " = " + val.text);
                break;
            }

            case LOP_GETUPVAL:
                write_reg(A, {upval_name(B), 100, true, true});
                break;

            case LOP_SETUPVAL: {
                ExprVal val = read_expr(A);
                materialize_heap_dependent();
                emit(upval_name(B) + " = " + val.text);
                break;
            }

            case LOP_GETIMPORT: {
                // Build import path from aux directly if constant[D] wasn't formatted cleanly.
                std::string imp;
                if (static_cast<uint32_t>(D) < p.k.size() && p.k[D].kind == DecompConstant::Kind::Import) {
                    imp = const_expr_at(static_cast<uint32_t>(D));
                } else {
                    const uint32_t count = aux >> 30;
                    const uint32_t ids[3] = {(aux >> 20) & 0x3ffu, (aux >> 10) & 0x3ffu, aux & 0x3ffu};
                    for (uint32_t i = 0; i < count && i < 3; ++i) {
                        std::string part = const_str_at(ids[i]);
                        if (i == 0) imp = part;
                        else if (is_valid_ident(part)) imp += "." + part;
                        else imp += "[" + quote_lua_string(part) + "]";
                    }
                    if (imp.empty()) imp = const_expr_at(static_cast<uint32_t>(D));
                }
                write_reg(A, {imp, 100, true, true});
                break;
            }

            case LOP_GETTABLE: {
                ExprVal tbl = read_expr(B);
                ExprVal key = read_expr(C);
                write_reg(A, {wrap_prec(tbl, 90) + "[" + key.text + "]", 95, true, true});
                break;
            }

            case LOP_SETTABLE: {
                ExprVal val = read_expr(A);
                ExprVal tbl = read_expr(B);
                ExprVal key = read_expr(C);
                materialize_heap_dependent();
                emit(wrap_prec(tbl, 90) + "[" + key.text + "] = " + val.text);
                break;
            }

            case LOP_GETTABLEKS:
            case LOP_GETUDATAKS: {
                const uint32_t kidx = (op == LOP_GETUDATAKS) ? LUAU_INSN_AUX_KV16(aux)
                                                             : (aux < p.k.size() ? aux : LUAU_INSN_AUX_KV16(aux));
                ExprVal tbl = read_expr(B);
                write_reg(A, {field_access(tbl, const_str_at(kidx)), 95, true, true});
                break;
            }

            case LOP_SETTABLEKS:
            case LOP_SETUDATAKS: {
                const uint32_t kidx = (op == LOP_SETUDATAKS) ? LUAU_INSN_AUX_KV16(aux)
                                                             : (aux < p.k.size() ? aux : LUAU_INSN_AUX_KV16(aux));
                ExprVal val = read_expr(A);
                ExprVal tbl = read_expr(B);
                materialize_heap_dependent();
                emit(field_access(tbl, const_str_at(kidx)) + " = " + val.text);
                break;
            }

            case LOP_GETTABLEN: {
                ExprVal tbl = read_expr(B);
                write_reg(A, {wrap_prec(tbl, 90) + "[" + std::to_string(C + 1) + "]", 95, true, true});
                break;
            }

            case LOP_SETTABLEN: {
                ExprVal val = read_expr(A);
                ExprVal tbl = read_expr(B);
                materialize_heap_dependent();
                emit(wrap_prec(tbl, 90) + "[" + std::to_string(C + 1) + "] = " + val.text);
                break;
            }

            case LOP_NAMECALL:
            case LOP_NAMECALLUDATA: {
                const uint32_t kidx = (op == LOP_NAMECALLUDATA) ? LUAU_INSN_AUX_KV16(aux)
                                                                : (aux < p.k.size() ? aux : LUAU_INSN_AUX_KV16(aux));
                ExprVal obj = read_expr(B);
                if (A + 1 >= regs.size()) regs.resize(A + 16);
                regs[A].has_pending = false;
                regs[A].is_method_self = true;
                regs[A].method_obj = wrap_prec(obj, 90);
                regs[A].method_name = const_str_at(kidx);
                regs[A + 1].pending = obj;
                regs[A + 1].has_pending = true;
                break;
            }

            case LOP_NEWCLOSURE: {
                uint32_t skip_caps = 0;
                const uint32_t child_idx = (static_cast<uint32_t>(D) < p.child_protos.size())
                                               ? p.child_protos[D]
                                               : UINT32_MAX;
                materialize_all_pending();
                std::string fn_text = decompile_child_closure(child_idx, skip_caps, pc + static_cast<uint32_t>(step));
                write_reg_stmt(A, fn_text);
                pc += static_cast<uint32_t>(step) + skip_caps;
                continue;
            }

            case LOP_DUPCLOSURE: {
                uint32_t child_idx = UINT32_MAX;
                if (static_cast<uint32_t>(D) < p.k.size() && p.k[D].kind == DecompConstant::Kind::Closure) {
                    child_idx = p.k[D].closure_proto_idx;
                }
                materialize_all_pending();
                uint32_t unused = 0;
                std::string fn_text = decompile_child_closure(child_idx, unused, pc + static_cast<uint32_t>(step));
                write_reg_stmt(A, fn_text);
                break;
            }

            case LOP_NEWTABLE:
            case LOP_DUPTABLE: {
                // Collect immediate SETLIST if it follows right after.
                write_reg_stmt(A, "{}");
                break;
            }

            case LOP_SETLIST: {
                const uint8_t tbl_reg = A;
                const uint8_t start_reg = B;
                const std::string tbl_name = ensure_local_name(tbl_reg);
                if (C == 0) {
                    const int end_r = (last_multret_reg >= static_cast<int>(start_reg))
                                          ? last_multret_reg
                                          : static_cast<int>(start_reg);
                    for (int r = start_reg; r < end_r; ++r) {
                        ExprVal v = read_expr(static_cast<uint8_t>(r));
                        emit(tbl_name + "[" + std::to_string(aux + (r - start_reg)) + "] = " + v.text);
                    }
                    ExprVal tail = read_expr(static_cast<uint8_t>(end_r));
                    emit("for _i, _v in ipairs({" + tail.text + "}) do");
                    indent++;
                    emit(tbl_name + "[" + std::to_string(aux + (end_r - start_reg) - 1) + " + _i] = _v");
                    indent--;
                    emit("end");
                    last_multret_reg = -1;
                } else {
                    const int count = static_cast<int>(C) - 1;
                    for (int i = 0; i < count; ++i) {
                        ExprVal v = read_expr(static_cast<uint8_t>(start_reg + i));
                        emit(tbl_name + "[" + std::to_string(aux + i) + "] = " + v.text);
                    }
                }
                break;
            }

            case LOP_CALL:
            case LOP_CALLFB: {
                const bool is_nc = (A < regs.size() && regs[A].is_method_self);
                const std::string obj_expr = is_nc ? regs[A].method_obj : "";
                const std::string meth_name = is_nc ? regs[A].method_name : "";
                const ExprVal callee = is_nc ? ExprVal{} : read_expr(A);

                std::vector<std::string> args;
                const int first_arg = is_nc ? (A + 2) : (A + 1);
                if (B == 0) {
                    const int end_r = (last_multret_reg >= first_arg) ? last_multret_reg : first_arg;
                    for (int r = first_arg; r <= end_r; ++r) {
                        args.push_back(read_expr(static_cast<uint8_t>(r)).text);
                    }
                    last_multret_reg = -1;
                } else {
                    const int end_arg = A + static_cast<int>(B);
                    for (int r = first_arg; r < end_arg; ++r) {
                        args.push_back(read_expr(static_cast<uint8_t>(r)).text);
                    }
                }

                std::string call_str;
                if (is_nc) {
                    if (is_valid_ident(meth_name)) {
                        call_str = obj_expr + ":" + meth_name + "(";
                    } else {
                        call_str = obj_expr + "[" + quote_lua_string(meth_name) + "](" + obj_expr;
                        if (!args.empty()) call_str += ", ";
                    }
                } else {
                    call_str = wrap_prec(callee, 90) + "(";
                }
                for (size_t i = 0; i < args.size(); ++i) {
                    if (i > 0) call_str += ", ";
                    call_str += args[i];
                }
                call_str += ")";

                // Materialize heap-dependent pending regs AFTER evaluating call arguments.
                materialize_heap_dependent();

                if (A < regs.size()) regs[A].is_method_self = false;
                if (C == 1) {
                    emit(call_str);
                } else if (C == 2) {
                    write_reg_stmt(A, call_str);
                } else if (C == 0) {
                    write_reg(A, {call_str, 95, false, true});
                    last_multret_reg = A;
                } else {
                    const int nres = static_cast<int>(C) - 1;
                    bool all_new = true;
                    for (int i = 0; i < nres; ++i) {
                        const uint8_t rr = static_cast<uint8_t>(A + i);
                        if (rr < regs.size() && regs[rr].declared) all_new = false;
                    }
                    std::string lhs;
                    for (int i = 0; i < nres; ++i) {
                        const uint8_t rr = static_cast<uint8_t>(A + i);
                        if (rr >= regs.size()) regs.resize(rr + 16);
                        regs[rr].has_pending = false;
                        if (!regs[rr].declared) {
                            regs[rr].declared = true;
                            regs[rr].local_name = "v" + std::to_string(next_tmp_id++);
                        }
                        if (i > 0) lhs += ", ";
                        lhs += regs[rr].local_name;
                    }
                    emit((all_new ? "local " : "") + lhs + " = " + call_str);
                }
                break;
            }

            case LOP_RETURN: {
                if (B == 1) {
                    emit("return");
                } else if (B == 0) {
                    const int end_r = (last_multret_reg >= static_cast<int>(A)) ? last_multret_reg : static_cast<int>(A);
                    std::string ret = "return ";
                    for (int r = A; r <= end_r; ++r) {
                        if (r > A) ret += ", ";
                        ret += read_expr(static_cast<uint8_t>(r)).text;
                    }
                    emit(ret);
                    last_multret_reg = -1;
                } else {
                    std::string ret = "return ";
                    for (int i = 0; i < static_cast<int>(B) - 1; ++i) {
                        if (i > 0) ret += ", ";
                        ret += read_expr(static_cast<uint8_t>(A + i)).text;
                    }
                    emit(ret);
                }
                break;
            }

            case LOP_GETVARARGS: {
                if (B == 0) {
                    write_reg(A, {"...", 100, true, false});
                    last_multret_reg = A;
                } else if (B == 2) {
                    write_reg_stmt(A, "...");
                } else if (B > 2) {
                    std::string lhs;
                    for (int i = 0; i < static_cast<int>(B) - 1; ++i) {
                        const uint8_t rr = static_cast<uint8_t>(A + i);
                        if (rr >= regs.size()) regs.resize(rr + 16);
                        regs[rr].has_pending = false;
                        if (!regs[rr].declared) {
                            regs[rr].declared = true;
                            regs[rr].local_name = "v" + std::to_string(next_tmp_id++);
                        }
                        if (i > 0) lhs += ", ";
                        lhs += regs[rr].local_name;
                    }
                    emit("local " + lhs + " = ...");
                }
                break;
            }

            // Binary arithmetic
            case LOP_ADD: case LOP_SUB: case LOP_MUL: case LOP_DIV: case LOP_IDIV: case LOP_MOD: case LOP_POW:
            case LOP_AND: case LOP_OR: {
                const char* sym = "+";
                int prec = 60;
                if (op == LOP_SUB) { sym = "-"; prec = 60; }
                else if (op == LOP_MUL) { sym = "*"; prec = 70; }
                else if (op == LOP_DIV) { sym = "/"; prec = 70; }
                else if (op == LOP_IDIV) { sym = "//"; prec = 70; }
                else if (op == LOP_MOD) { sym = "%"; prec = 70; }
                else if (op == LOP_POW) { sym = "^"; prec = 80; }
                else if (op == LOP_AND) { sym = "and"; prec = 30; }
                else if (op == LOP_OR) { sym = "or"; prec = 20; }
                ExprVal lhs = read_expr(B);
                ExprVal rhs = read_expr(C);
                write_reg(A, {wrap_prec(lhs, prec) + " " + sym + " " + wrap_prec(rhs, prec + 1), prec, lhs.is_pure && rhs.is_pure, lhs.depends_heap || rhs.depends_heap});
                break;
            }

            case LOP_ADDK: case LOP_SUBK: case LOP_MULK: case LOP_DIVK: case LOP_IDIVK: case LOP_MODK: case LOP_POWK:
            case LOP_ANDK: case LOP_ORK: {
                const char* sym = "+";
                int prec = 60;
                if (op == LOP_SUBK) { sym = "-"; prec = 60; }
                else if (op == LOP_MULK) { sym = "*"; prec = 70; }
                else if (op == LOP_DIVK) { sym = "/"; prec = 70; }
                else if (op == LOP_IDIVK) { sym = "//"; prec = 70; }
                else if (op == LOP_MODK) { sym = "%"; prec = 70; }
                else if (op == LOP_POWK) { sym = "^"; prec = 80; }
                else if (op == LOP_ANDK) { sym = "and"; prec = 30; }
                else if (op == LOP_ORK) { sym = "or"; prec = 20; }
                ExprVal lhs = read_expr(B);
                write_reg(A, {wrap_prec(lhs, prec) + " " + sym + " " + const_expr_at(C), prec, lhs.is_pure, lhs.depends_heap});
                break;
            }

            case LOP_SUBRK:
            case LOP_DIVRK: {
                const char* sym = (op == LOP_SUBRK) ? "-" : "/";
                const int prec = (op == LOP_SUBRK) ? 60 : 70;
                ExprVal rhs = read_expr(C);
                write_reg(A, {const_expr_at(B) + " " + sym + " " + wrap_prec(rhs, prec + 1), prec, rhs.is_pure, rhs.depends_heap});
                break;
            }

            case LOP_CONCAT: {
                std::string s;
                bool dep = false;
                for (int r = B; r <= C; ++r) {
                    ExprVal v = read_expr(static_cast<uint8_t>(r));
                    dep = dep || v.depends_heap;
                    if (r > B) s += " .. ";
                    s += wrap_prec(v, 50);
                }
                write_reg(A, {s, 50, true, dep});
                break;
            }

            case LOP_NOT: {
                ExprVal v = read_expr(B);
                write_reg(A, {"not " + wrap_prec(v, 76), 75, v.is_pure, v.depends_heap});
                break;
            }

            case LOP_MINUS: {
                ExprVal v = read_expr(B);
                write_reg(A, {"-" + wrap_prec(v, 76), 75, v.is_pure, v.depends_heap});
                break;
            }

            case LOP_LENGTH: {
                ExprVal v = read_expr(B);
                write_reg(A, {"#" + wrap_prec(v, 76), 75, v.is_pure, v.depends_heap});
                break;
            }

            case LOP_FORNPREP: {
                const int32_t target = static_cast<int32_t>(pc) + 1 + D;
                if (target > static_cast<int32_t>(pc) && target <= static_cast<int32_t>(end_pc)) {
                    // Look for matching FORNLOOP right before `target`.
                    const std::string limit_s = read_expr(A).text;
                    const std::string step_s = read_expr(static_cast<uint8_t>(A + 1)).text;
                    const std::string init_s = read_expr(static_cast<uint8_t>(A + 2)).text;
                    materialize_all_pending();
                    if (A + 2 >= regs.size()) regs.resize(A + 16);
                    regs[A + 2].declared = true;
                    regs[A + 2].has_pending = false;
                    regs[A + 2].local_name = "i" + std::to_string(next_tmp_id++);
                    emit("for " + regs[A + 2].local_name + " = " + init_s + ", " + limit_s +
                         (step_s == "1" ? "" : ", " + step_s) + " do");
                    indent++;
                    const uint32_t loop_end = static_cast<uint32_t>(target);
                    const uint32_t body_end = (loop_end > 0) ? (loop_end - 1) : loop_end;
                    decompile_range(pc + static_cast<uint32_t>(step), body_end, static_cast<int32_t>(loop_end), pc + static_cast<uint32_t>(step));
                    indent--;
                    emit("end");
                    pc = loop_end;
                    continue;
                }
                break;
            }

            case LOP_FORNLOOP:
                // Handled by FORNPREP loop wrapper
                break;

            case LOP_FORGPREP:
            case LOP_FORGPREP_NEXT:
            case LOP_FORGPREP_INEXT: {
                const int32_t loop_pc = static_cast<int32_t>(pc) + 1 + D;
                if (loop_pc > static_cast<int32_t>(pc) && loop_pc < static_cast<int32_t>(end_pc) &&
                    LUAU_INSN_OP(p.code[loop_pc]) == LOP_FORGLOOP) {
                    const uint32_t fl_insn = p.code[loop_pc];
                    const uint32_t fl_aux = (static_cast<size_t>(loop_pc + 1) < p.code.size()) ? p.code[loop_pc + 1] : 1;
                    const uint32_t nvars = std::max<uint32_t>(1, fl_aux & 0xffu);
                    const std::string iter_s = read_expr(A).text;
                    materialize_all_pending();
                    std::string vars_str;
                    for (uint32_t vi = 0; vi < nvars; ++vi) {
                        const uint8_t vr = static_cast<uint8_t>(A + 3 + vi);
                        if (vr >= regs.size()) regs.resize(vr + 16);
                        regs[vr].declared = true;
                        regs[vr].has_pending = false;
                        regs[vr].local_name = "v" + std::to_string(next_tmp_id++);
                        if (vi > 0) vars_str += ", ";
                        vars_str += regs[vr].local_name;
                    }
                    std::string gen = iter_s;
                    const std::string state_s = read_expr(static_cast<uint8_t>(A + 1)).text;
                    if (op == LOP_FORGPREP_NEXT && state_s != "nil") {
                        gen = "pairs(" + state_s + ")";
                    } else if (op == LOP_FORGPREP_INEXT && state_s != "nil") {
                        gen = "ipairs(" + state_s + ")";
                    }
                    emit("for " + vars_str + " in " + gen + " do");
                    indent++;
                    const uint32_t fl_len = static_cast<uint32_t>(std::max(1, Luau::getOpLength(LOP_FORGLOOP)));
                    const int32_t exit_pc = loop_pc + static_cast<int32_t>(fl_len);
                    decompile_range(pc + static_cast<uint32_t>(step), static_cast<uint32_t>(loop_pc), exit_pc, pc + static_cast<uint32_t>(step));
                    indent--;
                    emit("end");
                    (void)fl_insn;
                    pc = static_cast<uint32_t>(exit_pc);
                    continue;
                }
                break;
            }

            case LOP_FORGLOOP:
                break;

            case LOP_JUMP:
            case LOP_JUMPBACK:
            case LOP_JUMPX: {
                const int32_t off = get_jump_offset(op, insn);
                const int32_t target = static_cast<int32_t>(pc) + 1 + off;
                if (break_pc >= 0 && target == break_pc) {
                    emit("break");
                }
                break;
            }

            default:
                if (is_conditional_jump(op)) {
                    const int32_t target = static_cast<int32_t>(pc) + 1 + D;
                    uint8_t bool_reg = 0;
                    int32_t after_bool = 0;
                    if (target > static_cast<int32_t>(pc) &&
                        is_bool_load_pair(static_cast<uint32_t>(target), bool_reg, after_bool)) {
                        ExprVal cond = cond_for_jump(pc, false);
                        write_reg(bool_reg, cond);
                        pc = static_cast<uint32_t>(after_bool);
                        continue;
                    }
                    // Forward if / while block
                    if (target > static_cast<int32_t>(pc) && target <= static_cast<int32_t>(end_pc)) {
                        materialize_all_pending();
                        // Jump is taken when condition is false for `then` / `while` block:
                        ExprVal cond = cond_for_jump(pc, false);
                        uint32_t then_end = static_cast<uint32_t>(target);
                        int32_t else_end = -1;
                        bool is_while = false;
                        uint32_t prev_pc = pc + static_cast<uint32_t>(step);
                        uint32_t last_insn_pc = prev_pc;
                        while (prev_pc < then_end) {
                            last_insn_pc = prev_pc;
                            prev_pc = static_cast<uint32_t>(next_pc_after(prev_pc));
                        }
                        if (last_insn_pc < then_end && last_insn_pc >= pc + static_cast<uint32_t>(step)) {
                            const uint32_t last_insn = p.code[last_insn_pc];
                            const LuauOpcode lop = static_cast<LuauOpcode>(LUAU_INSN_OP(last_insn));
                            if (lop == LOP_JUMP || lop == LOP_JUMPBACK || lop == LOP_JUMPX) {
                                const int32_t jtgt = static_cast<int32_t>(last_insn_pc) + 1 + get_jump_offset(lop, last_insn);
                                if (jtgt <= static_cast<int32_t>(pc)) {
                                    is_while = true;
                                    then_end = last_insn_pc;
                                } else if (jtgt > target && jtgt <= static_cast<int32_t>(end_pc)) {
                                    then_end = last_insn_pc;
                                    else_end = jtgt;
                                }
                            }
                        }
                        if (is_while) {
                            emit("while " + cond.text + " do");
                            indent++;
                            decompile_range(pc + static_cast<uint32_t>(step), then_end, static_cast<int32_t>(target), pc);
                            materialize_all_pending();
                            indent--;
                            emit("end");
                            pc = static_cast<uint32_t>(target);
                            continue;
                        }
                        emit("if " + cond.text + " then");
                        indent++;
                        decompile_range(pc + static_cast<uint32_t>(step), then_end, break_pc, loop_start_pc);
                        materialize_all_pending();
                        indent--;
                        if (else_end > target) {
                            emit("else");
                            indent++;
                            decompile_range(static_cast<uint32_t>(target), static_cast<uint32_t>(else_end), break_pc, loop_start_pc);
                            materialize_all_pending();
                            indent--;
                            emit("end");
                            pc = static_cast<uint32_t>(else_end);
                        } else {
                            emit("end");
                            pc = static_cast<uint32_t>(target);
                        }
                        continue;
                    }
                    // Backward conditional jump -> repeat-style guard at end of loop
                    if (target < static_cast<int32_t>(pc) && target >= static_cast<int32_t>(loop_start_pc)) {
                        ExprVal cond = cond_for_jump(pc, false);
                        emit("if " + cond.text + " then");
                        indent++;
                        emit("break");
                        indent--;
                        emit("end");
                    }
                }
                break;
            }

            pc += static_cast<uint32_t>(step);
        }
    }
};

} // namespace

bool parse_luau_bytecode(const std::string& bc,
                         bool decode_wire_opcodes,
                         DecompModule& out,
                         std::string& err) {
    out = DecompModule{};
    size_t pos = 0;
    if (!read_u8(bc, pos, out.version)) {
        err = "empty bytecode";
        return false;
    }
    if (out.version < LBC_VERSION_MIN || out.version > LBC_VERSION_MAX) {
        err = "unsupported bytecode version";
        return false;
    }

    uint8_t types_version = 0;
    if (out.version >= 4) {
        if (!read_u8(bc, pos, types_version)) {
            err = "truncated bytecode types version";
            return false;
        }
    }

    uint32_t string_count = 0;
    if (!read_varint(bc, pos, string_count) || string_count > 1u << 22) {
        err = "invalid string count";
        return false;
    }
    out.strings.resize(string_count);
    for (uint32_t i = 0; i < string_count; ++i) {
        uint32_t len = 0;
        if (!read_varint(bc, pos, len) || len > bc.size() - pos) {
            err = "invalid string entry";
            return false;
        }
        out.strings[i].assign(bc.data() + pos, len);
        pos += len;
    }

    if (types_version == 3) {
        while (pos < bc.size()) {
            uint8_t idx = 0;
            if (!read_u8(bc, pos, idx)) {
                err = "truncated userdata type table";
                return false;
            }
            if (idx == 0) break;
            uint32_t name_ref = 0;
            if (!read_varint(bc, pos, name_ref)) {
                err = "invalid userdata type name";
                return false;
            }
        }
    }

    uint32_t proto_count = 0;
    if (!read_varint(bc, pos, proto_count) || proto_count == 0 || proto_count > 1u << 20) {
        err = "invalid proto count";
        return false;
    }
    out.protos.resize(proto_count);

    for (uint32_t i = 0; i < proto_count; ++i) {
        uint32_t proto_size = 0;
        size_t proto_start = pos;
        if (out.version >= 12) {
            if (!read_varint(bc, pos, proto_size) || proto_size > bc.size() - pos) {
                err = "invalid proto size";
                return false;
            }
            proto_start = pos;
        }
        if (!parse_proto_block(bc, pos, out.version, types_version, decode_wire_opcodes,
                               out.strings, out.protos[i], err)) {
            return false;
        }
        if (out.version >= 12) {
            pos = proto_start + proto_size;
        }
    }

    if (!read_varint(bc, pos, out.main_proto) || out.main_proto >= out.protos.size()) {
        err = "invalid main proto index";
        return false;
    }
    return true;
}

std::string decompile_module(const DecompModule& mod) {
    if (mod.protos.empty() || mod.main_proto >= mod.protos.size()) {
        return "-- Empty bytecode\n";
    }
    ProtoDecompiler dec(mod, mod.protos[mod.main_proto], 0);
    return dec.render_top_level();
}

std::string decompile_luau_bytecode(const std::string& bc, bool decode_wire_opcodes) {
    DecompModule mod;
    std::string err;
    if (!parse_luau_bytecode(bc, decode_wire_opcodes, mod, err)) {
        return "-- Decompilation failed: " + err + "\n";
    }
    return decompile_module(mod);
}

} // namespace alterror
