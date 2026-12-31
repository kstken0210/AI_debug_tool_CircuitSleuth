"""[B09] Deterministic Firmware Code Analyzer (no execution, line-accurate extraction & unit sanity).

- ID: B09 | Job: Parse C/C++/header files for I2C, GPIO/PinMap (ESP32 GPIO34-39), CAN, MOSFET params & unit errors
- Depends on: B04 (schemas), B07 (units)
- Test: pytest tests/test_i2c_pipeline.py tests/test_pr2_extensions.py -v

Static Analysis Boundary (ESP32 ADC2/Wi-Fi temporal overlap):
- Lightweight pure-Python static scanner for embedded ESP32/Arduino firmware (not a full ISO C++17/20 compiler frontend).
- Supported subset: Arduino (.ino), ESP-IDF C, and realistic single- or multi-file embedded C++17/20 firmware
  (global setup/loop entry points vs namespaced/qualified/overloaded helpers, standard non-exception control flow
  including ordinary do-while break/continue reachability, full controlled-statement dead-branch bounds, C++ &&-over-||
  short-circuit precedence and scope, and reachable first-iteration do-while(false), direct/helper-up-to-depth-8/
  directly-invoked-local-lambda reachable non-dead Wi-Fi radio-stop propagation, symmetric 8-hop stop and restart helper
  bounds, statement-level and verified comma-operator same-block restart cancellation in callers and helpers,
  comments/strings, #if 0, cycle-guarded #define up to depth 4, standard/generic/immediately-invoked local lambdas,
  standard namespaces/aliases/using namespace/using-declarations, common struct/class/union/enum/typedef/using types
  with trailing declarators, outer receiver variables, and canonical single-builtin specializations).
- Out-of-scope constructs (full compiler-frontend features such as arbitrary partial/dependent/non-canonical template
  specializations, SFINAE/concepts/requires, ADL/overload resolution, C++ exception-flow and catch-type FAIL proofs for
  try/catch/throw, unverified sub-statement compound expression-sequencing FAIL proofs, indirect dynamic callables such
  as std::function/function pointers/virtual dispatch/pointer aliasing/mutable lambda capture reassignment, unuploaded
  #include expansion, function-like macros, and synthetic adversarial multi-TU namespace/shadowing/using-graph compiler
  puzzles not representing realistic embedded sketches; deferred to a future AST-backed parser) must degrade fail-safely:
  never raise uncaught exceptions (zero HTTP 500 across /evidence and /analyze), maintain bounded termination under
  strict work budgets even on deeply nested or malformed input, and emit WARN when a conflict is detected and none of
  the same-function, setup()->loop(), or loop() wrap-around patterns can independently prove runtime overlap (while
  independently proven runtime overlap remains FAIL; calls hidden inside unuploaded headers or unsupported compiler
  syntax may go undetected).
"""

from __future__ import annotations

import bisect
import re
from typing import Any

from analyzers.units import parse_7bit_i2c_addr
from context.schemas import ExtractedCodeParam, FirmwareFileInput, ProblemDomain

# ESP32 hardware datasheet (Section 2.2): GPIO 34, 35, 36, 39 are Input-Only (no output driver / no internal pull-up)
ESP32_INPUT_ONLY_GPIOS: frozenset[int] = frozenset({34, 35, 36, 39})
# Classic ESP32 strapping pins (Espressif ESP32 Hardware Design Guidelines)
ESP32_CLASSIC_STRAPPING_GPIOS: frozenset[int] = frozenset({0, 2, 5, 12, 15})
# Classic ESP32 ADC2 GPIOs & channel-to-GPIO map (ADC2 cannot run concurrently with active Wi-Fi)
ESP32_CLASSIC_ADC2_GPIOS: frozenset[int] = frozenset({0, 2, 4, 12, 13, 14, 15, 25, 26, 27})
ESP32_CLASSIC_ADC2_CHANNEL_TO_GPIO: dict[int, int] = {
    0: 4,
    1: 0,
    2: 2,
    3: 15,
    4: 13,
    5: 12,
    6: 14,
    7: 27,
    8: 25,
    9: 26,
}

_DEFINE_RE = re.compile(r"^\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)\s+([^\r\n/]+)")
_WIRE_BEGIN_RE = re.compile(r"Wire\.begin\s*\(\s*([A-Za-z0-9_]+)\s*,\s*([A-Za-z0-9_]+)\s*\)")
_WIRE_CLOCK_RE = re.compile(r"Wire\.setClock\s*\(\s*([A-Za-z0-9_+-]+)\s*\)")
_WIRE_TX_RE = re.compile(r"Wire\.beginTransmission\s*\(\s*([A-Za-z0-9_]+)\s*\)")
_PINMODE_OUT_RE = re.compile(r"pinMode\s*\(\s*([A-Za-z0-9_]+)\s*,\s*OUTPUT\s*\)")
_PINMODE_ANY_RE = re.compile(r"pinMode\s*\(\s*([A-Za-z0-9_]+)\s*,")
_DIGITAL_WRITE_RE = re.compile(r"digitalWrite\s*\(\s*([A-Za-z0-9_]+)\s*,")
_DIGITAL_READ_RE = re.compile(r"digitalRead\s*\(\s*([A-Za-z0-9_]+)\s*\)")
_ANALOG_READ_RE = re.compile(r"\banalogRead\s*\(\s*([A-Za-z0-9_]+)\s*\)")
_ADC2_GET_RAW_RE = re.compile(r"\badc2_get_raw\s*\(\s*ADC2_CHANNEL_([0-9])\b")
_WIFI_ACTIVE_RE = re.compile(r"\b(?:WiFi\.begin|WiFi\.softAP|esp_wifi_start)\s*\(")
# WiFi.disconnect() defaults to wifioff=false (AP disconnect only; radio/ADC2 remains active!).
# Strictly match COMPLETE call arguments (including multi-line calls) so `WiFi.disconnect(true && false)` NEVER false-matches!
_WIFI_STOP_RE = re.compile(
    r"\b(?:"
    r"WiFi\.disconnect\s*\(\s*(?:true|1)\s*(?:,\s*(?:true|false|0|1)\s*)?\)|"
    r"WiFi\.mode\s*\(\s*WIFI_OFF\s*\)|"
    r"esp_wifi_stop\s*\(\s*\)"
    r")",
    re.DOTALL,
)
_SERIAL_BEGIN_RE = re.compile(r"\bSerial([0-2])?\.begin\s*\(\s*([A-Za-z0-9_+-]+)")
_UART_BAUD_FIELD_RE = re.compile(r"\.baud_rate\s*=\s*([A-Za-z0-9_+-]+)")
_HEX_RE = re.compile(r"\b0[xX][0-9A-Fa-f]{1,2}\b")
_INT_RE = re.compile(r"\A[+-]?\d+\Z")
_TWAI_RATE_RE = re.compile(r"TWAI_TIMING_CONFIG_(\d+)(KBITS|MBITS)", re.IGNORECASE)
_TWAI_MODE_RE = re.compile(r"TWAI_MODE_(NORMAL|NO_ACK|LISTEN_ONLY)")
_ESP32_VARIANT_RE = re.compile(r"\besp32[-_\s]?(?:s2|s3|c2|c3|c6|h2|p4)\b", re.IGNORECASE)
_ESP32_CLASSIC_RE = re.compile(r"\b(?:esp32[-_\s]?wroom[-_\s]?32|esp32[-_\s]?wrover|esp32[-_\s]?d0wd|esp32)\b", re.IGNORECASE)
_FUNC_SETUP_RE = re.compile(r"\bvoid\s+setup\s*\(")
_FUNC_LOOP_RE = re.compile(r"\bvoid\s+loop\s*\(")
_FUNC_OTHER_RE = re.compile(r"\b(?:void|int|bool|float|double|uint\d+_t|esp_err_t|static\s+\w+)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(")
_COND_STMT_RE = re.compile(r"(?:if(?:\s+constexpr)?|else\s+if(?:\s+constexpr)?|switch|while|for|catch)\s*\(")
_PAREN_CALL_GAP_RE = re.compile(r"\)\s*\(")
_QUAL_IDENT_FULL_RE = re.compile(r"(?:::\s*)?[A-Za-z_][A-Za-z0-9_]*(?:\s*::\s*[A-Za-z_][A-Za-z0-9_]*)*")
_SHADOW_NON_TYPE_WORDS = frozenset(
    {
        "return",
        "co_return",
        "co_yield",
        "co_await",
        "throw",
        "else",
        "do",
        "case",
        "goto",
        "delete",
        "new",
        "sizeof",
        "alignof",
        "and",
        "or",
        "not",
        "xor",
        "bitand",
        "bitor",
        "compl",
        "not_eq",
        "and_eq",
        "or_eq",
        "xor_eq",
    }
)
# Standalone `else` is conditional; `do { ... } while (cond);` executes its body unconditionally on first entry
_COND_NO_PAREN_RE = re.compile(r"else\b(?!\s+if\b)")
_DO_KW_RE = re.compile(r"do\b")
_GOTO_RE = re.compile(r"goto\s+([A-Za-z_][A-Za-z0-9_]*)\b")
_LABEL_RE = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*:(?!:)")
_DEFAULT_LABEL_RE = re.compile(r"default\s*:(?!:)")
_CASE_KW_RE = re.compile(r"case\b")
_EARLY_EXIT_RE = re.compile(r"(?:break|continue|return|throw)\b")
_TRY_KW_RE = re.compile(r"try\b")
_ALT_SC_KW_RE = re.compile(r"\b(?:and|or)\b")
_ALT_SC_OPERATORS = {"and": "&&", "or": "||"}
_LAMBDA_INTRO_PREV_KEYWORDS = frozenset(
    {"return", "co_return", "co_yield", "co_await", "throw", "new", "delete", "case", "else", "do"}
)
_LOCAL_TYPE_KEYWORDS = frozenset({"struct", "class", "union"})
_RVALUE_REF_TYPE_KEYWORDS = frozenset(
    {
        "auto",
        "const",
        "volatile",
        "int",
        "bool",
        "char",
        "wchar_t",
        "char8_t",
        "char16_t",
        "char32_t",
        "short",
        "long",
        "float",
        "double",
        "signed",
        "unsigned",
        "void",
        "size_t",
        "ptrdiff_t",
        "intptr_t",
        "uintptr_t",
        "uint8_t",
        "uint16_t",
        "uint32_t",
        "uint64_t",
        "int8_t",
        "int16_t",
        "int32_t",
        "int64_t",
        "esp_err_t",
        "String",
    }
)
_TEMPLATE_NON_ID_KEYWORDS = frozenset(
    {
        "if",
        "else",
        "while",
        "for",
        "switch",
        "return",
        "case",
        "do",
        "throw",
        "sizeof",
        "alignof",
        "co_return",
        "co_yield",
        "co_await",
        "requires",
        "new",
        "delete",
    }
)
_STD_PLAIN_TYPES = frozenset(
    {
        "string",
        "wstring",
        "u8string",
        "u16string",
        "u32string",
        "string_view",
        "any",
        "monostate",
        "nullptr_t",
        "byte",
        "size_t",
        "ptrdiff_t",
        "int8_t",
        "int16_t",
        "int32_t",
        "int64_t",
        "uint8_t",
        "uint16_t",
        "uint32_t",
        "uint64_t",
    }
)
_STD_TEMPLATE_TYPES = frozenset(
    {
        "pair",
        "tuple",
        "vector",
        "array",
        "deque",
        "list",
        "forward_list",
        "set",
        "multiset",
        "map",
        "multimap",
        "unordered_set",
        "unordered_map",
        "stack",
        "queue",
        "priority_queue",
        "optional",
        "variant",
        "expected",
        "span",
        "basic_string",
        "basic_string_view",
        "unique_ptr",
        "shared_ptr",
        "weak_ptr",
        "function",
        "reference_wrapper",
        "initializer_list",
        "atomic",
        "complex",
        "ratio",
        "duration",
        "time_point",
        "bitset",
        "valarray",
        "numeric_limits",
        "allocator",
        "char_traits",
        "enable_if",
        "conditional",
        "decay",
        "remove_reference",
        "remove_cv",
        "remove_cvref",
        "remove_const",
        "add_lvalue_reference",
        "add_rvalue_reference",
        "type_identity",
        "common_type",
        "underlying_type",
        "is_same",
        "is_integral",
        "is_floating_point",
        "is_arithmetic",
        "is_signed",
        "is_unsigned",
        "is_const",
        "is_reference",
        "is_pointer",
        "is_array",
        "is_class",
        "is_enum",
        "is_void",
        "is_convertible",
        "is_invocable",
        "is_constructible",
        "integral_constant",
        "bool_constant",
    }
)
_STD_TEMPLATE_VARS = frozenset(
    {
        "is_same_v",
        "is_integral_v",
        "is_floating_point_v",
        "is_arithmetic_v",
        "is_signed_v",
        "is_unsigned_v",
        "is_const_v",
        "is_reference_v",
        "is_pointer_v",
        "is_array_v",
        "is_class_v",
        "is_enum_v",
        "is_void_v",
        "is_convertible_v",
        "is_invocable_v",
        "is_constructible_v",
        "tuple_size_v",
        "extent_v",
        "conjunction_v",
        "disjunction_v",
        "negation_v",
    }
)
_STD_TEMPLATE_ALIAS_TYPES = frozenset(
    {
        "enable_if_t",
        "conditional_t",
        "decay_t",
        "remove_reference_t",
        "remove_cv_t",
        "remove_cvref_t",
        "remove_const_t",
        "add_lvalue_reference_t",
        "add_rvalue_reference_t",
        "type_identity_t",
        "common_type_t",
        "underlying_type_t",
    }
)
_STD_TEMPLATE_FUNCS = frozenset(
    {
        "get",
        "min",
        "max",
        "clamp",
        "swap",
        "move",
        "forward",
        "exchange",
        "as_const",
        "make_pair",
        "make_tuple",
        "make_unique",
        "make_shared",
        "make_optional",
        "tie",
        "forward_as_tuple",
        "static_cast",
        "reinterpret_cast",
        "const_cast",
        "dynamic_cast",
        "bit_cast",
        "size",
        "empty",
        "data",
        "begin",
        "end",
        "addressof",
        "invoke",
        "apply",
        "visit",
        "holds_alternative",
        "get_if",
    }
)
_DECL_SPEC_KEYWORDS = frozenset(
    {
        "static",
        "extern",
        "inline",
        "constexpr",
        "constinit",
        "consteval",
        "thread_local",
        "mutable",
        "register",
        "const",
        "volatile",
        "unsigned",
        "signed",
        "long",
        "short",
        "typename",
    }
)
_NON_DECL_START_KEYWORDS = frozenset(
    {
        "return",
        "co_return",
        "co_yield",
        "co_await",
        "goto",
        "break",
        "continue",
        "if",
        "else",
        "while",
        "for",
        "do",
        "switch",
        "case",
        "default",
        "try",
        "catch",
        "throw",
        "delete",
        "sizeof",
        "alignof",
        "namespace",
        "template",
        "requires",
        "public",
        "private",
        "protected",
    }
)
# Exact ISO C++20 [lex.key] Table 5 reserved keywords + 11 alternative operator tokens (92 total).
# Intentionally excludes non-keyword library typedefs/classes (e.g. `String`, `size_t`, `uint32_t`, `esp_err_t`)
# and contextual identifiers (`final`, `override`, `import`, `module`), which are legal C++20 namespace names.
_ISO_CPP20_KEYWORDS = frozenset(
    {
        "alignas",
        "alignof",
        "and",
        "and_eq",
        "asm",
        "auto",
        "bitand",
        "bitor",
        "bool",
        "break",
        "case",
        "catch",
        "char",
        "char8_t",
        "char16_t",
        "char32_t",
        "class",
        "compl",
        "concept",
        "const",
        "consteval",
        "constexpr",
        "constinit",
        "const_cast",
        "continue",
        "co_await",
        "co_return",
        "co_yield",
        "decltype",
        "default",
        "delete",
        "do",
        "double",
        "dynamic_cast",
        "else",
        "enum",
        "explicit",
        "export",
        "extern",
        "false",
        "float",
        "for",
        "friend",
        "goto",
        "if",
        "inline",
        "int",
        "long",
        "mutable",
        "namespace",
        "new",
        "noexcept",
        "not",
        "not_eq",
        "nullptr",
        "operator",
        "or",
        "or_eq",
        "private",
        "protected",
        "public",
        "register",
        "reinterpret_cast",
        "requires",
        "return",
        "short",
        "signed",
        "sizeof",
        "static",
        "static_assert",
        "static_cast",
        "struct",
        "switch",
        "template",
        "this",
        "thread_local",
        "throw",
        "true",
        "try",
        "typedef",
        "typeid",
        "typename",
        "union",
        "unsigned",
        "using",
        "virtual",
        "void",
        "volatile",
        "wchar_t",
        "while",
        "xor",
        "xor_eq",
    }
)
# C++ keywords that can NEVER serve as a namespace/class qualifier before `::` (e.g. `const ::unit::T&&`, `return ::pick<...>`)
_CPP_NON_QUALIFIER_KEYWORDS = _ISO_CPP20_KEYWORDS
_USING_ALIAS_RE = re.compile(r"\busing\s+([A-Za-z_][A-Za-z0-9_]*)\s*=")
_TYPEDEF_RE = re.compile(r"\btypedef\b[^;{}]*?\b([A-Za-z_][A-Za-z0-9_]*)\s*(?:\[\s*[^\]\n]*\s*\]\s*)*;")
_TAG_TYPE_DEF_RE = re.compile(
    r"\b(?:struct|class|union|enum(?:\s+(?:class|struct))?)\s+"
    r"(?:(?:\[\[[^\]]*\]\]|alignas\s*\([^)]*\))\s+)*"
    r"([A-Za-z_][A-Za-z0-9_]*)\b"
)
_TEMPLATE_KW_RE = re.compile(r"\btemplate\s*<")
_TEMPLATE_TYPE_PARAM_RE = re.compile(r"\b(?:typename|class)\s+(?:\.\.\.\s*)?([A-Za-z_][A-Za-z0-9_]*)\b")
_IDENT_AT_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")


def _match_switch_label(text: str, pos: int) -> int | None:
    """Match a C/C++ `default:` or `case <const-expr>:` label starting at `pos`,
    scanning across balanced `()`, `{}`, `[]`, `::`, and ternary `?:` inside `<const-expr>`
    so C++17 list-initialized cases like `case int{1}:` are recognized cleanly."""
    m_def = _DEFAULT_LABEL_RE.match(text, pos)
    if m_def:
        return m_def.end()
    m_case = _CASE_KW_RE.match(text, pos)
    if not m_case:
        return None
    n = len(text)
    j = m_case.end()
    paren = 0
    brace = 0
    bracket = 0
    tern = 0
    while j < n:
        ch = text[j]
        if ch == "(":
            paren += 1
        elif ch == ")":
            if paren == 0:
                return None
            paren -= 1
        elif ch == "{":
            brace += 1
        elif ch == "}":
            if brace == 0:
                return None
            brace -= 1
        elif ch == "[":
            bracket += 1
        elif ch == "]":
            if bracket == 0:
                return None
            bracket -= 1
        elif paren == 0 and brace == 0 and bracket == 0:
            if ch == ";":
                return None
            if ch == "?":
                tern += 1
            elif ch == ":":
                if j + 1 < n and text[j + 1] == ":":
                    j += 2
                    continue
                if tern > 0:
                    tern -= 1
                else:
                    return j + 1
        j += 1
    return None
_PREPROC_IF0_RE = re.compile(r"^\s*#\s*if\s+0\b")
_PREPROC_IF_ANY_RE = re.compile(r"^\s*#\s*if(?:def|ndef)?\b")
_PREPROC_ELSE_RE = re.compile(r"^\s*#\s*(?:else|elif)\b")
_PREPROC_ENDIF_RE = re.compile(r"^\s*#\s*endif\b")


def _splice_cpp_line_continuations_with_map(source: str) -> tuple[str, list[int]]:
    """Apply C++ Translation Phase 2 (`\\` + LF/CRLF line splicing) BEFORE lexing while recording
    the EXACT original 1-based physical line number for every emitted character."""
    norm = source.replace("\r\n", "\n").replace("\r", "\n")
    if "\\\n" not in norm:
        out_lines: list[int] = []
        for phys_line, piece in enumerate(norm.splitlines(keepends=True), start=1):
            out_lines.extend([phys_line] * len(piece))
        return norm, out_lines
    out: list[str] = []
    out_lines = []
    phys_line = 1
    i = 0
    n = len(norm)
    while i < n:
        ch = norm[i]
        if ch == "\\" and i + 1 < n and norm[i + 1] == "\n":
            phys_line += 1
            i += 2
            continue
        out.append(ch)
        out_lines.append(phys_line)
        if ch == "\n":
            phys_line += 1
        i += 1
    return "".join(out), out_lines


def _strip_comments_and_strings_with_line_map(
    source: str,
    *,
    strip_strings: bool = False,
) -> tuple[str, list[int]]:
    """Apply C++ Phase-2 line splicing and remove // and /* ... */ comments (and optionally string/char literals)
    while preserving a 1-to-1 physical 1-based line-number map for every output character."""
    spliced, sp_lines = _splice_cpp_line_continuations_with_map(source)
    if "//" not in spliced and "/*" not in spliced and '"' not in spliced and "'" not in spliced:
        return spliced, sp_lines
    out: list[str] = []
    out_lines: list[int] = []
    i = 0
    n = len(spliced)
    in_str: str | None = None
    while i < n:
        ch = spliced[i]
        ln = sp_lines[i]
        if in_str is not None:
            if ch == "\\" and i + 1 < n:
                nxt = spliced[i + 1]
                nxt_ln = sp_lines[i + 1]
                if not strip_strings:
                    out.append(ch)
                    out_lines.append(ln)
                    out.append(nxt)
                    out_lines.append(nxt_ln)
                elif nxt == "\n":
                    out.append("\n")
                    out_lines.append(nxt_ln)
                i += 2
                continue
            if ch == in_str:
                in_str = None
                out.append(ch)
                out_lines.append(ln)
            elif ch == "\n":
                out.append("\n")
                out_lines.append(ln)
            elif not strip_strings:
                out.append(ch)
                out_lines.append(ln)
            i += 1
            continue
        # Recognize C++14/17/20 numeric literals (including digit separators like `1'000`, `0x1'FF`, `0b10'11`)
        # BEFORE checking `'` as a char literal (token-start guard ensures `u8'a'` is still treated as a char literal!).
        if ch.isdigit() and (i == 0 or not (spliced[i - 1].isalnum() or spliced[i - 1] == "_")):
            out.append(ch)
            out_lines.append(ln)
            i += 1
            while i < n:
                c = spliced[i]
                cln = sp_lines[i]
                if c == "'":
                    if i + 1 < n and (spliced[i + 1].isalnum() or spliced[i + 1] == "_"):
                        out.append(c)
                        out_lines.append(cln)
                        out.append(spliced[i + 1])
                        out_lines.append(sp_lines[i + 1])
                        i += 2
                        continue
                    break
                if c.isalnum() or c == "_" or c == ".":
                    out.append(c)
                    out_lines.append(cln)
                    i += 1
                    continue
                if c in ("+", "-") and out and out[-1] in ("e", "E", "p", "P"):
                    out.append(c)
                    out_lines.append(cln)
                    i += 1
                    continue
                break
            continue
        if ch in ('"', "'"):
            in_str = ch
            out.append(ch)
            out_lines.append(ln)
            i += 1
            continue
        if ch == "/" and i + 1 < n and spliced[i + 1] == "/":
            while i < n and spliced[i] != "\n":
                i += 1
            continue
        if ch == "/" and i + 1 < n and spliced[i + 1] == "*":
            # ISO C++ Phase 3: replace the ENTIRE block comment (even multi-line!) with ONE single separating space
            # while `sp_lines` preserves exact 1-based physical line numbers for every character after `*/`!
            out.append(" ")
            out_lines.append(ln)
            i += 2
            while i < n:
                if spliced[i] == "*" and i + 1 < n and spliced[i + 1] == "/":
                    i += 2
                    break
                i += 1
            continue
        out.append(ch)
        out_lines.append(ln)
        i += 1
    return "".join(out), out_lines


def _strip_comments_and_strings_preserve_lines(source: str, *, strip_strings: bool = False) -> str:
    text, _ = _strip_comments_and_strings_with_line_map(source, strip_strings=strip_strings)
    return text


def _strip_if0_blocks_with_line_map(source: str, char_lines: list[int]) -> tuple[str, list[int]]:
    """Blank out lines inside #if 0 ... #endif blocks while keeping exact 1-to-1 per-character physical line mapping."""
    out_chars: list[str] = []
    out_lines: list[int] = []
    stack: list[bool] = []
    n = len(source)
    i = 0
    while i < n:
        nl_pos = source.find("\n", i)
        line_end = n if nl_pos == -1 else nl_pos
        line = source[i:line_end]
        disabled = False
        if _PREPROC_IF0_RE.match(line):
            stack.append(True)
            disabled = True
        elif _PREPROC_IF_ANY_RE.match(line):
            stack.append(False)
            disabled = any(stack)
        elif _PREPROC_ELSE_RE.match(line):
            if stack and stack[-1]:
                stack[-1] = False
            disabled = True
        elif _PREPROC_ENDIF_RE.match(line):
            if stack:
                stack.pop()
            disabled = True
        else:
            disabled = any(stack)

        if not disabled and line:
            out_chars.extend(line)
            out_lines.extend(char_lines[i:line_end])
        if nl_pos != -1:
            out_chars.append("\n")
            out_lines.append(char_lines[nl_pos])
            i = nl_pos + 1
        else:
            break
    return "".join(out_chars), out_lines


def _strip_if0_blocks_preserve_lines(source: str) -> str:
    """Blank out lines inside #if 0 ... #endif blocks (supporting nesting) while keeping exact 1-based line numbers."""
    lines = source.splitlines()
    out: list[str] = []
    # Stack entries: True if this #if frame is disabled (#if 0), False otherwise
    stack: list[bool] = []
    for line in lines:
        if _PREPROC_IF0_RE.match(line):
            stack.append(True)
            out.append("")
            continue
        if _PREPROC_IF_ANY_RE.match(line):
            stack.append(False)
            out.append("" if any(stack) else line)
            continue
        if _PREPROC_ELSE_RE.match(line):
            if stack and stack[-1]:
                # Entering #else branch of #if 0 -> re-enable this frame
                stack[-1] = False
            out.append("")
            continue
        if _PREPROC_ENDIF_RE.match(line):
            if stack:
                stack.pop()
            out.append("")
            continue
        out.append("" if any(stack) else line)
    return "\n".join(out)


def _strip_c_comments_preserve_lines(source: str) -> str:
    return _strip_comments_and_strings_preserve_lines(source, strip_strings=False)


_MAX_SAFE_INT_DIGITS = 24


def _safe_parse_int(tok: str, base: int = 10) -> int | None:
    """Parse a bounded integer literal safely without ever triggering Python's 4300-digit int() ValueError."""
    s = tok.strip()
    if not s:
        return None
    body = s.lstrip("+-")
    if base == 16 and body.lower().startswith("0x"):
        body = body[2:]
    if not body or len(body) > _MAX_SAFE_INT_DIGITS:
        return None
    try:
        return int(s, base)
    except ValueError:
        return None


def _resolve_int(
    token: str,
    defines: dict[str, tuple[str, str, int]],
    *,
    max_depth: int = 4,
    _visited: set[str] | None = None,
) -> int | None:
    """Resolve integer literals or multi-hop #define chains up to max_depth with cycle protection."""
    tok = token.strip().strip("() ").replace("_", "").replace("'", "")
    for suffix in ("UL", "ul", "LU", "lu", "U", "u", "L", "l"):
        if tok.endswith(suffix) and len(tok) > len(suffix) and tok[:-len(suffix)].lstrip("+-").isdigit():
            tok = tok[:-len(suffix)]
            break
    if _INT_RE.fullmatch(tok):
        return _safe_parse_int(tok, 10)
    if _HEX_RE.fullmatch(tok):
        return _safe_parse_int(tok, 16)
    if max_depth <= 0:
        return None
    raw_key = token.strip().strip("() ")
    visited = _visited if _visited is not None else set()
    if raw_key in defines and raw_key not in visited:
        next_visited = visited | {raw_key}
        return _resolve_int(defines[raw_key][0], defines, max_depth=max_depth - 1, _visited=next_visited)
    return None


def _detect_mcu_family_from_text(text: str) -> str:
    """Identify classic ESP32 strictly while excluding ESP32-S2/S3/C2/C3/C6/H2/P4 variants."""
    if _ESP32_VARIANT_RE.search(text):
        return "esp32_variant"
    if _ESP32_CLASSIC_RE.search(text):
        return "esp32_classic"
    return "unknown"


_CONTAINER_HEADER_RE = re.compile(r"\b(?:namespace|class|struct|union|extern)\b")
_NON_GLOBAL_CONTAINER_RE = re.compile(r"\b(?:namespace|class|struct|union)\b")
_NS_CONTAINER_NAME_RE = re.compile(
    r"\bnamespace\s+(?:(?:\[\[[^\]]*\]\]\s+)*)?([A-Za-z_][A-Za-z0-9_]*(?:\s*::\s*[A-Za-z_][A-Za-z0-9_]*)*)"
)
_TAG_CONTAINER_NAME_RE = re.compile(
    r"\b(?:class|struct|union)\s+(?:(?:\[\[[^\]]*\]\]|alignas\s*\([^)]*\))\s+)*([A-Za-z_][A-Za-z0-9_]*)\b"
)
_USING_NS_DIRECTIVE_RE = re.compile(
    r"\busing\s+namespace\s+(::\s*)?([A-Za-z_][A-Za-z0-9_]*(?:\s*::\s*[A-Za-z_][A-Za-z0-9_]*)*)\s*;"
)
_NS_ALIAS_SIMPLE_RE = re.compile(
    r"\bnamespace\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(::\s*)?([A-Za-z_][A-Za-z0-9_]*(?:\s*::\s*[A-Za-z_][A-Za-z0-9_]*)*)\s*;"
)
_USING_TYPE_ALIAS_RE = re.compile(
    r"\busing\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([^;{}\n]{1,200});"
)
_USING_KW_RE = re.compile(r"\busing\b")
_USING_DECL_ITEM_RE = re.compile(
    r"^(?:typename\s+)?(::\s*)?((?:[A-Za-z_][A-Za-z0-9_]*\s*::\s*)+)([A-Za-z_][A-Za-z0-9_]*)$"
)
_TYPEDEF_TYPE_ALIAS_RE = re.compile(
    r"\btypedef\b([^;{}\n]{1,200});"
)
_TEMPLATE_PREFIX_RE = re.compile(r"\btemplate\s*<")
_MAX_CONTAINER_DEPTH = 256
_MAX_USING_BFS_STEPS = 60_000
_MAX_HELPER_STOP_HOPS = 8


def _iter_using_decl_stmts(text: str) -> list[tuple[int, str]]:
    """Single-pass O(N) zero-backtracking scanner for C++17/20 `using-declaration` statements (`using ...;`).
    Never re-scans failed spans even on 200,000 chars of unclosed `using ` repetitions."""
    if "using" not in text:
        return []
    out: list[tuple[int, str]] = []
    n = len(text)
    pos = 0
    while pos < n:
        m = _USING_KW_RE.search(text, pos)
        if not m:
            break
        start = m.start()
        j = m.end()
        if j >= n or not text[j].isspace():
            pos = j
            continue
        while j < n and text[j].isspace():
            j += 1
        if text.startswith("namespace", j) and (j + 9 >= n or not (text[j + 9].isalnum() or text[j + 9] == "_")):
            pos = j + 9
            continue
        k = j
        hit_semi = False
        restart_at_using = False
        while k < n:
            ch = text[k]
            if ch == ";":
                hit_semi = True
                break
            if ch in ("=", "{", "}", "(", ")"):
                break
            if (
                ch == "u"
                and text.startswith("using", k)
                and (k == 0 or not (text[k - 1].isalnum() or text[k - 1] == "_"))
                and (k + 5 >= n or not (text[k + 5].isalnum() or text[k + 5] == "_"))
            ):
                restart_at_using = True
                break
            k += 1
        if restart_at_using:
            pos = k
            continue
        if not hit_semi:
            if k >= n:
                break
            pos = k + 1
            continue
        body = text[j:k]
        if "::" in body:
            out.append((start, body))
        pos = k + 1
    return out


def _extract_using_decl_items(body_str: str) -> list[tuple[bool, tuple[str, ...], str]]:
    """Parse C++17/20 `using [typename] [::]Qual::Name [, ...];` declaration items into `(is_global, qual_segs, name)`."""
    out: list[tuple[bool, tuple[str, ...], str]] = []
    for raw_part in body_str.split(","):
        part = raw_part.strip()
        if "::" not in part:
            continue
        if part.count("::") >= _MAX_CONTAINER_DEPTH:
            p_clean = part[8:].lstrip() if part.startswith("typename") and len(part) > 8 and part[8].isspace() else part
            is_g = p_clean.startswith("::")
            leaf = p_clean.rsplit("::", 1)[-1].strip()
            if _IDENT_AT_RE.fullmatch(leaf) and leaf not in _ISO_CPP20_KEYWORDS:
                out.append((is_g, _DEGRADED_NS_SENTINEL, leaf))
            continue
        m_u = _USING_DECL_ITEM_RE.match(part)
        if not m_u:
            continue
        leaf = m_u.group(3)
        if leaf in _ISO_CPP20_KEYWORDS:
            continue
        q_segs = tuple(s.strip() for s in m_u.group(2).split("::") if s.strip())
        if q_segs:
            out.append((bool(m_u.group(1)), q_segs, leaf))
    return out
_FUNC_CALL_SITE_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^;{}()]{1,80}>\s*)?\(")
_CORE_OBJECT_RECEIVERS = frozenset({"WiFi", "Serial", "Serial0", "Serial1", "Serial2", "Wire"})
_DECL_BEFORE_CALLEE_WORDS = frozenset(
    {"void", "int", "bool", "auto", "static", "inline", "virtual", "const", "unsigned", "signed", "float", "double", "char", "long", "short", "esp_err_t", "extern"}
)
_EXCLUDED_HELPER_CALLEES = frozenset({"begin", "softAP", "esp_wifi_start", "analogRead", "adc2_get_raw"})
_FUNC_HEADER_RE = re.compile(
    r"(?:^|[;{}])\s*(?:(?:static|inline|extern|const|unsigned|signed|volatile|virtual|IRAM_ATTR)\s+)*"
    r"[A-Za-z_][A-Za-z0-9_:<>*&\s]*?\s+(?:[A-Za-z_][A-Za-z0-9_]*::)*([A-Za-z_][A-Za-z0-9_]*)\s*\([^;{}]*\)\s*(?:const\s*)?(?:override\s*)?\{",
    re.MULTILINE,
)


def _has_top_level_paren(hdr: str) -> bool:
    """Return True if `hdr` contains `(` outside balanced C++ attribute `[ [ ... ] ]` and `<...>` template args."""
    n = len(hdr)
    i = 0
    while i < n:
        ch = hdr[i]
        if ch == "[":
            nxt = _skip_cpp_attr_specifier(hdr, i)
            if nxt >= 0:
                i = nxt
                continue
        if ch == "<":
            gt = _skip_template_angle_forward(hdr, i)
            if gt >= 0:
                i = gt + 1
                continue
        if ch == "(":
            return True
        i += 1
    return False


def _find_func_param_close_paren(text: str, before_brace_idx: int) -> int:
    """Walk backward from `before_brace_idx` (just before `{`) across trailing C++ function qualifiers
    (`const`, `volatile`, `override`, `final`, `mutable`, `&`, `&&`, `[[...]]`, `noexcept(...)`, `requires(...)`,
    and trailing return types `-> <type-id>` including templates like `-> Box<int>` or `-> decltype(...)`)
    and return the index of the closing `)` of the function's parameter list, or -1."""

    def _scan_back_to_arrow(start_j: int) -> int:
        """Scan backward from `start_j` across a trailing return type (skipping balanced `<...>`, `(...)`, `[...]`,
        `{...}`) to locate top-level `->`; return index immediately before `->`, or -1 if not found."""
        j = start_j
        while j >= 0 and text[j] not in ";{}":
            ch_j = text[j]
            if ch_j == ">" and j > 0 and text[j - 1] == "-":
                return j - 2
            if ch_j == ">":
                op_a = _skip_balanced_backward(text, j, "<", ">")
                if op_a < 0:
                    return -1
                j = op_a - 1
                continue
            if ch_j == ")":
                op_p = _skip_balanced_backward(text, j, "(", ")")
                if op_p < 0:
                    return -1
                j = op_p - 1
                continue
            if ch_j == "]":
                op_b = _skip_balanced_backward(text, j, "[", "]")
                if op_b < 0:
                    return -1
                j = op_b - 1
                continue
            j -= 1
        return -1

    k = before_brace_idx
    while k >= 0:
        while k >= 0 and text[k].isspace():
            k -= 1
        if k < 0:
            return -1
        ch = text[k]
        if ch == "&":
            # Could be ref-qualifier `void f() &` OR trailing return type `auto f() -> Box<int>&`
            arrow_prev = _scan_back_to_arrow(k - 1)
            if arrow_prev >= 0:
                k = arrow_prev
                continue
            k -= 1
            continue
        if ch == ")":
            op = _skip_balanced_backward(text, k, "(", ")")
            if op < 0:
                return -1
            w_prev, prev_i = _read_word_backward(text, op - 1)
            if w_prev in ("noexcept", "requires"):
                k = prev_i
                continue
            if w_prev == "decltype":
                arrow_prev = _scan_back_to_arrow(prev_i)
                if arrow_prev >= 0:
                    k = arrow_prev
                    continue
                return -1
            return k
        if ch == "]":
            # Skip trailing C++ attribute `[ [ ... ] ]`
            prev_r = k - 1
            while prev_r >= 0 and text[prev_r].isspace():
                prev_r -= 1
            if prev_r >= 0 and text[prev_r] == "]":
                in_op = _skip_balanced_backward(text, prev_r, "[", "]")
                if in_op > 0:
                    prev_l = in_op - 1
                    while prev_l >= 0 and text[prev_l].isspace():
                        prev_l -= 1
                    if prev_l >= 0 and text[prev_l] == "[":
                        k = prev_l - 1
                        continue
            return -1
        if ch.isalnum() or ch == "_":
            w, prev_i = _read_word_backward(text, k)
            if w in ("const", "volatile", "override", "final", "mutable", "noexcept"):
                k = prev_i
                continue
            arrow_prev = _scan_back_to_arrow(prev_i)
            if arrow_prev >= 0:
                k = arrow_prev
                continue
            return -1
        if ch in (">", "*"):
            # Trailing return type ending in template `-> Box<int>` or pointer `-> int*`
            arrow_prev = _scan_back_to_arrow(k)
            if arrow_prev >= 0:
                k = arrow_prev
                continue
            return -1
        return -1
    return -1


def _extract_container_path_segments(
    hdr_no_brace: str,
    *,
    open_brace_off: int = -1,
    anon_tag_prefix: str = "",
) -> tuple[tuple[str, ...], bool]:
    """Return `(added_scope_segments, is_non_global_container)` for a container header before `{`."""
    if not _NON_GLOBAL_CONTAINER_RE.search(hdr_no_brace):
        return (), False
    m_ns = _NS_CONTAINER_NAME_RE.search(hdr_no_brace)
    if m_ns:
        if m_ns.group(1).count("::") >= _MAX_CONTAINER_DEPTH:
            return ("<degraded>",), True
        segs = tuple(s.strip() for s in m_ns.group(1).split("::") if s.strip())
        return (segs or ("<anon>",)), True
    if re.search(r"\bnamespace\b", hdr_no_brace):
        return ("<anon>",), True
    m_tag = _TAG_CONTAINER_NAME_RE.search(hdr_no_brace)
    if m_tag:
        tname = m_tag.group(1)
        if tname not in _ISO_CPP20_KEYWORDS:
            return (tname,), True
    if open_brace_off >= 0 and _LOCAL_TAG_HDR_RE.search(hdr_no_brace):
        return (f"<anon_tag:{anon_tag_prefix}:{open_brace_off}>",), True
    return ("<anon>",), True


def _extract_func_header_info(hdr_slice: str) -> tuple[str, bool, bool, bool, bool, tuple[str, ...]] | None:
    """Extract `(fname, is_qualified, is_template, is_zero_arg, is_global_rooted, qual_prefix_segs)` from a C/C++
    function header ending in `{`, supporting nested `{}` inside default arguments."""
    if not hdr_slice.endswith("{"):
        return None
    close_p = _find_func_param_close_paren(hdr_slice, len(hdr_slice) - 2)
    if close_p < 0:
        return None
    open_p = _skip_balanced_backward(hdr_slice, close_p, "(", ")")
    if open_p < 0:
        return None
    # Reject lambdas / variable initializers with a top-level `=` before the parameter list `(`
    p_d = b_d = c_d = 0
    i = 0
    while i < open_p:
        ch = hdr_slice[i]
        if ch == "<" and p_d == 0 and b_d == 0 and c_d == 0:
            gt = _skip_template_angle_forward(hdr_slice, i)
            if gt >= 0 and gt < open_p:
                i = gt + 1
                continue
        elif ch == "(":
            p_d += 1
        elif ch == ")":
            p_d = max(0, p_d - 1)
        elif ch == "[":
            b_d += 1
        elif ch == "]":
            b_d = max(0, b_d - 1)
        elif ch == "{":
            c_d += 1
        elif ch == "}":
            c_d = max(0, c_d - 1)
        elif ch == "=" and p_d == 0 and b_d == 0 and c_d == 0:
            return None
        i += 1
    fname, before_fname = _read_word_backward(hdr_slice, open_p - 1)
    if not fname or fname in _ISO_CPP20_KEYWORDS:
        return None
    is_qualified, is_global_rooted, q_segs, _ = _read_qualified_prefix_backward(hdr_slice, before_fname)
    is_template = bool(_TEMPLATE_PREFIX_RE.search(hdr_slice[:open_p]))
    params_inner = hdr_slice[open_p + 1 : close_p].strip()
    is_zero_arg = params_inner == "" or params_inner == "void"
    return fname, is_qualified, is_template, is_zero_arg, is_global_rooted, tuple(q_segs)


def _has_balanced_parens_and_brackets(text: str, start: int, end: int) -> bool:
    """Return True iff `(...)`, `[...]`, and `{...}` are properly nested & balanced inside `text[start:end]`."""
    stk: list[str] = []
    for pos in range(start, end):
        ch = text[pos]
        if ch == "(":
            stk.append(")")
        elif ch == "[":
            stk.append("]")
        elif ch == "{":
            stk.append("}")
        elif ch in (")", "]", "}"):
            if not stk or stk[-1] != ch:
                return False
            stk.pop()
    return not stk


def _extract_func_name_from_header(hdr_slice: str) -> str | None:
    """Extract function identifier from a C/C++ function header ending in `{`."""
    info = _extract_func_header_info(hdr_slice)
    return info[0] if info is not None else None


def _index_function_spans_detailed(
    text: str,
    *,
    anon_tag_prefix: str = "",
) -> tuple[list[tuple[int, int, str, int]], dict[int, tuple[str, tuple[str, ...]]]]:
    """Locate function spans `(body_start, body_end, scope_kind, unique_def_id)` plus per-`def_id`
    qualified identity `(canonical_qual_name, enclosing_scope_path)`.

    Uses an explicit iterative stack and O(N) precomputed brace pairs so deeply nested namespaces/classes
    never trigger Python RecursionError. Marks depth-exceeded or unclosed-brace regions as `("degraded", 0)`
    so incomplete scope data degrades conservatively to WARN rather than false FAIL. Only global, unqualified,
    non-template, zero-arg `setup()` and `loop()` functions are tagged as Arduino entry points.
    """
    n = len(text)
    brace_match: dict[int, int] = {}
    brace_stack: list[int] = []
    for pos, ch in enumerate(text):
        if ch == "{":
            brace_stack.append(pos)
        elif ch == "}" and brace_stack:
            brace_match[brace_stack.pop()] = pos

    raw_spans: list[tuple[int, int, str, str, tuple[str, ...]]] = []
    # Stack entries: (start, end, container_depth, in_non_global_container, container_path)
    region_stack: list[tuple[int, int, int, bool, tuple[str, ...]]] = [(0, n, 0, False, ())]

    while region_stack:
        start, end, depth, in_non_global, container_path = region_stack.pop()
        decl_start = start
        paren_depth = 0
        bracket_depth = 0
        i = start
        while i < end:
            ch = text[i]
            if ch == "(":
                paren_depth += 1
                i += 1
                continue
            if ch == ")":
                paren_depth = max(0, paren_depth - 1)
                i += 1
                continue
            if ch == "[":
                bracket_depth += 1
                i += 1
                continue
            if ch == "]":
                bracket_depth = max(0, bracket_depth - 1)
                i += 1
                continue
            if ch == ";" and paren_depth == 0 and bracket_depth == 0:
                decl_start = i + 1
                i += 1
                continue
            if ch == "<" and paren_depth == 0 and bracket_depth == 0:
                gt = _skip_template_angle_forward(text, i)
                if gt >= 0 and gt < end:
                    i = gt + 1
                    continue
            if ch == "{" and paren_depth == 0 and bracket_depth == 0:
                hdr_slice = text[decl_start : i + 1]
                close_b = brace_match.get(i)
                if close_b is None or close_b >= end:
                    # Unclosed/malformed `{` reaching EOF: never swallow following functions into a false FAIL span
                    raw_spans.append((i, end, "degraded", "", ()))
                    break
                body_end = close_b + 1
                hdr_no_brace = hdr_slice[:-1]
                if _CONTAINER_HEADER_RE.search(hdr_no_brace) and not _has_top_level_paren(hdr_no_brace):
                    added_segs, is_non_global = _extract_container_path_segments(
                        hdr_no_brace, open_brace_off=i, anon_tag_prefix=anon_tag_prefix
                    )
                    next_depth = depth + max(1, len(added_segs))
                    if next_depth > _MAX_CONTAINER_DEPTH or added_segs == ("<degraded>",):
                        # Depth budget exceeded: preserve uncertainty via a degraded span instead of recursing/dropping
                        raw_spans.append((i, body_end, "degraded", "", ()))
                    else:
                        child_non_global = in_non_global or is_non_global
                        child_path = container_path + added_segs
                        region_stack.append((i + 1, close_b, next_depth, child_non_global, child_path))
                else:
                    info = _extract_func_header_info(hdr_slice)
                    if info is not None:
                        if not _has_balanced_parens_and_brackets(text, i + 1, close_b):
                            # Malformed unbalanced `(...)` or `[...]` inside function body: degrade conservatively to WARN
                            raw_spans.append((i, body_end, "degraded", "", ()))
                        else:
                            fname, is_qualified, is_template, is_zero_arg, is_global_rooted, q_segs = info
                            is_arduino_entry = (
                                fname in ("setup", "loop")
                                and not in_non_global
                                and not is_qualified
                                and not is_template
                                and is_zero_arg
                            )
                            kind = fname if is_arduino_entry else f"func:{fname}"
                            full_path = (q_segs + (fname,)) if is_global_rooted else (container_path + q_segs + (fname,))
                            qual_name = "::".join(full_path)
                            enclosing_path = full_path[:-1]
                            raw_spans.append((i, body_end, kind, qual_name, enclosing_path))
                i = body_end
                decl_start = body_end
                continue
            i += 1

    raw_spans.sort(key=lambda item: item[0])
    spans: list[tuple[int, int, str, int]] = []
    qual_by_id: dict[int, tuple[str, tuple[str, ...]]] = {}
    def_id = 0
    for b_start, b_end, kind, qual_name, enclosing_path in raw_spans:
        if kind == "degraded":
            spans.append((b_start, b_end, kind, 0))
        else:
            def_id += 1
            spans.append((b_start, b_end, kind, def_id))
            qual_by_id[def_id] = (qual_name, enclosing_path)
    return spans, qual_by_id


def _index_function_spans(text: str) -> list[tuple[int, int, str, int]]:
    """Locate exact (body_start_offset, body_end_offset, scope_kind, unique_def_id) for C/C++ functions."""
    spans, _ = _index_function_spans_detailed(text)
    return spans


def _build_line_offsets(lines: list[str]) -> list[int]:
    offsets: list[int] = []
    pos = 0
    for ln in lines:
        offsets.append(pos)
        pos += len(ln) + 1  # '\n'
    return offsets


def _offset_to_line_col(offset: int, line_offsets: list[int]) -> tuple[int, int]:
    lo, hi = 0, len(line_offsets) - 1
    while lo <= hi:
        mid = (lo + hi) // 2
        if line_offsets[mid] <= offset:
            lo = mid + 1
        else:
            hi = mid - 1
    idx = max(0, hi)
    return idx + 1, offset - line_offsets[idx]


def _skip_balanced_backward(text: str, close_idx: int, open_ch: str, close_ch: str) -> int:
    """Return index of matching `open_ch` for `text[close_idx] == close_ch`, or -1 if unmatched."""
    depth = 1
    j = close_idx - 1
    while j >= 0:
        ch = text[j]
        if ch == close_ch:
            depth += 1
        elif ch == open_ch:
            depth -= 1
            if depth == 0:
                return j
        j -= 1
    return -1


def _read_word_backward(text: str, end_idx: int) -> tuple[str, int]:
    """Read identifier ending at `end_idx` (inclusive), returning `(word, idx_before_word)`."""
    k = end_idx
    while k >= 0 and text[k].isspace():
        k -= 1
    if k < 0 or not (text[k].isalnum() or text[k] == "_"):
        return "", k
    w_end = k + 1
    while k >= 0 and (text[k].isalnum() or text[k] == "_"):
        k -= 1
    return text[k + 1 : w_end], k


def _skip_balanced_forward(text: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    """Return index of matching `close_ch` for `text[open_idx] == open_ch`, or -1 if unmatched."""
    n = len(text)
    depth = 1
    j = open_idx + 1
    while j < n:
        ch = text[j]
        if ch == open_ch:
            depth += 1
        elif ch == close_ch:
            depth -= 1
            if depth == 0:
                return j
        j += 1
    return -1


def _skip_template_angle_forward(text: str, lt_idx: int) -> int:
    """Return index of matching `>` for `template <...>` starting at `lt_idx`, or -1."""
    n = len(text)
    angle = 1
    p_d = 0
    b_d = 0
    c_d = 0
    j = lt_idx + 1
    while j < n:
        ch = text[j]
        if ch == "(":
            p_d += 1
        elif ch == ")":
            if p_d == 0:
                return -1
            p_d -= 1
        elif ch == "[":
            b_d += 1
        elif ch == "]":
            if b_d == 0:
                return -1
            b_d -= 1
        elif ch == "{":
            c_d += 1
        elif ch == "}":
            if c_d == 0:
                return -1
            c_d -= 1
        elif p_d == 0 and b_d == 0 and c_d == 0:
            if ch == ";":
                return -1
            if ch == "<":
                angle += 1
            elif ch == ">" and not (j > lt_idx and text[j - 1] == "-"):
                angle -= 1
                if angle == 0:
                    return j
        j += 1
    return -1


def _has_top_level_eq_inside(text: str, start: int, end: int) -> bool:
    """Return True if `text[start:end]` contains a single `=` (assignment/default-arg separator) outside `()`, `[]`, `{}`."""
    p_d = b_d = c_d = 0
    i = start
    while i < end:
        ch = text[i]
        if ch == "(":
            p_d += 1
        elif ch == ")":
            p_d = max(0, p_d - 1)
        elif ch == "[":
            b_d += 1
        elif ch == "]":
            b_d = max(0, b_d - 1)
        elif ch == "{":
            c_d += 1
        elif ch == "}":
            c_d = max(0, c_d - 1)
        elif ch == "=" and p_d == 0 and b_d == 0 and c_d == 0:
            prev_ch = text[i - 1] if i > start else ""
            next_ch = text[i + 1] if i + 1 < end else ""
            if prev_ch not in ("=", "!", "<", ">") and next_ch != "=":
                return True
        i += 1
    return False


def _split_top_level_commas(text: str, *, is_param_list: bool = False) -> list[str]:
    """Split `text` on commas outside balanced `()`, `[]`, `{}`, and verified `<...>` template argument lists.
    Never treats comparison `<` (e.g. `bool enabled = 1 < 2, bool Ready = false`) as opening a template list,
    and always returns a `list[str]` (empty list `[]` if delimiters are unbalanced)."""
    parts: list[str] = []
    n = len(text)
    start = 0
    p_d = b_d = c_d = 0
    idx = 0
    while idx < n:
        ch = text[idx]
        if ch == "(":
            p_d += 1
        elif ch == ")":
            if p_d == 0:
                return []
            p_d -= 1
        elif ch == "[":
            b_d += 1
        elif ch == "]":
            if b_d == 0:
                return []
            b_d -= 1
        elif ch == "{":
            c_d += 1
        elif ch == "}":
            if c_d == 0:
                return []
            c_d -= 1
        elif p_d == 0 and b_d == 0 and c_d == 0:
            if ch == "<":
                prev_i = idx - 1
                while prev_i >= start and text[prev_i].isspace():
                    prev_i -= 1
                # Case A: C++20 generic lambda template-parameter list `[]<class T = int, class U = int>(...)`
                # (capture `[...]` is NOT preceded by an identifier/subscript target like `arr[0]`).
                if prev_i >= start and text[prev_i] == "]":
                    open_b = _skip_balanced_backward(text, prev_i, "[", "]")
                    if open_b >= start:
                        before_b = open_b - 1
                        while before_b >= start and text[before_b].isspace():
                            before_b -= 1
                        is_subscript = before_b >= start and (
                            text[before_b].isalnum() or text[before_b] in ("_", ")", "]")
                        )
                        if not is_subscript:
                            gt = _skip_template_angle_forward(text, idx)
                            if gt >= 0:
                                idx = gt + 1
                                continue
                # Case B: Identifier-preceded template argument list (`std::pair<int, int>`, `fn<1, 2>()`),
                # never crossing a top-level `=` in a parameter list (which signals `x < y, bool b = z > w`).
                prev_word, _ = _read_word_backward(text, prev_i) if prev_i >= start else ("", -1)
                if prev_word and not prev_word[0].isdigit() and prev_word not in _ISO_CPP20_KEYWORDS:
                    gt = _skip_template_angle_forward(text, idx)
                    if gt >= 0 and not (is_param_list and _has_top_level_eq_inside(text, idx + 1, gt)):
                        idx = gt + 1
                        continue
            elif ch == ",":
                parts.append(text[start:idx])
                start = idx + 1
        idx += 1
    parts.append(text[start:])
    return parts


def _extract_param_name(param_str: str) -> str | None:
    """Extract parameter identifier from a single C++ parameter declaration (e.g. `const int& a = 0` -> `a`)."""
    # Strip default value `= ...` at top level
    p_d = b_d = c_d = 0
    n = len(param_str)
    cut = n
    idx = 0
    while idx < n:
        ch = param_str[idx]
        if ch == "(":
            p_d += 1
        elif ch == ")":
            if p_d == 0:
                return None
            p_d -= 1
        elif ch == "[":
            b_d += 1
        elif ch == "]":
            if b_d == 0:
                return None
            b_d -= 1
        elif ch == "{":
            c_d += 1
        elif ch == "}":
            if c_d == 0:
                return None
            c_d -= 1
        elif p_d == 0 and b_d == 0 and c_d == 0:
            if ch == "<":
                gt = _skip_template_angle_forward(param_str, idx)
                if gt >= 0 and not _has_top_level_eq_inside(param_str, idx + 1, gt):
                    idx = gt + 1
                    continue
            elif ch == "=":
                cut = idx
                break
        idx += 1
    head = param_str[:cut].strip()
    if not head or head == "void" or head == "...":
        return None
    # Strip trailing array brackets `[]`
    while head.endswith("]"):
        op = _skip_balanced_backward(head, len(head) - 1, "[", "]")
        if op < 0:
            break
        head = head[:op].strip()
    # Handle function-pointer parameter `int (*fn)(int)`
    if head.endswith(")"):
        op = _skip_balanced_backward(head, len(head) - 1, "(", ")")
        if op >= 0:
            before = head[:op].strip()
            if before.endswith(")"):
                op2 = _skip_balanced_backward(before, len(before) - 1, "(", ")")
                if op2 >= 0:
                    m_fp = re.search(r"([A-Za-z_][A-Za-z0-9_]*)\s*$", before[op2 + 1 : -1].strip())
                    if m_fp:
                        return m_fp.group(1)
    m_tail = re.search(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*$", head)
    if not m_tail:
        return None
    cand = m_tail.group(1)
    if cand in _RVALUE_REF_TYPE_KEYWORDS or cand in _DECL_SPEC_KEYWORDS:
        return None
    # Reject unnamed single-token type parameters like `void f(MyType)` (no prior type token!)
    prefix = head[: m_tail.start()].strip()
    if not prefix or prefix.endswith("::"):
        return None
    return cand


def _normalize_template_args(raw: str) -> str:
    """Normalize whitespace inside a `<...>` template argument list (e.g. `< const int * >` -> `<const int*>`)."""
    s = re.sub(r"\s+", " ", raw.strip())
    s = re.sub(r"\s*([<>,*&:])\s*", r"\1", s)
    return s


_CANONICAL_SINGLE_BUILTINS = frozenset(
    {"void", "bool", "char", "wchar_t", "char8_t", "char16_t", "char32_t", "int", "float", "double"}
)
# Sentinel returned when a class/template/type-alias IS found in the innermost scope (so shadowing stops outer
# lookup!) but its concrete specialization / member scope cannot be statically disambiguated -> fail-safe WARN.
_OPAQUE_TYPE_SCOPE = "<opaque_type>"


def _is_canonical_single_builtin_spec(norm_args: str) -> bool:
    """Return True iff `norm_args` is a single canonical builtin type like `<int>` or `<void>` that cannot alias another."""
    return (
        norm_args.startswith("<")
        and norm_args.endswith(">")
        and norm_args[1:-1] in _CANONICAL_SINGLE_BUILTINS
    )


def _make_scope(
    symbols: dict[str, str] | None = None,
    *,
    ns_key: str | None = None,
    using_ns: list[tuple[str, str]] | None = None,
    real_namespaces: set[str] | None = None,
    type_aliases: dict[str, str] | None = None,
    specialized_templates: dict[str, set[str]] | None = None,
    partial_spec_templates: set[str] | None = None,
) -> dict[str, Any]:
    """Create a lexical C++ scope frame holding direct bindings (`symbols`, including `ns_alias:<target>`)
    separately from active `using namespace` directives (`using_ns: list[(target_ns, lca_ns)]`)."""
    scope: dict[str, Any] = {
        "symbols": symbols if symbols is not None else {},
        "ns_key": ns_key,
        "using_ns": using_ns if using_ns is not None else [],
        "local_type_aliases": {},
    }
    if real_namespaces is not None:
        scope["real_namespaces"] = real_namespaces
    if type_aliases is not None:
        scope["type_aliases"] = type_aliases
    if specialized_templates is not None:
        scope["specialized_templates"] = specialized_templates
    if partial_spec_templates is not None:
        scope["partial_spec_templates"] = partial_spec_templates
    return scope


def _get_real_namespaces(scope_stack: list[dict[str, Any]]) -> set[str] | None:
    """Return the live set of true namespace keys (excluding `struct`/`class`/`union`/`enum` scopes) if tracked."""
    for sc in scope_stack:
        rns = sc.get("real_namespaces")
        if rns is not None:
            return rns
    return None


def _get_type_aliases(scope_stack: list[dict[str, Any]]) -> dict[str, str] | None:
    """Return the live map of type alias scope keys (e.g. `AliasT -> Types`) if tracked."""
    for sc in scope_stack:
        ta = sc.get("type_aliases")
        if ta is not None:
            return ta
    return None


def _get_spec_metadata(scope_stack: list[dict[str, Any]]) -> tuple[dict[str, set[str]], set[str]]:
    """Return `(specialized_templates, partial_spec_templates)` tracked in `scope_stack`."""
    specs: dict[str, set[str]] = {}
    partials: set[str] = set()
    for sc in scope_stack:
        if "specialized_templates" in sc:
            specs = sc["specialized_templates"]
        if "partial_spec_templates" in sc:
            partials = sc["partial_spec_templates"]
    return specs, partials


def _canon_type_alias(key: str, type_aliases: dict[str, str] | None) -> str:
    """Follow a chain of type aliases (e.g. `AliasT -> Types`) to the canonical member-scope key."""
    if not type_aliases:
        return key
    cur = key
    seen: set[str] = {cur}
    while cur in type_aliases:
        nxt = type_aliases[cur]
        if nxt in seen:
            break
        seen.add(nxt)
        cur = nxt
    return cur


def _lca_namespace(ns_a: str, ns_b: str) -> str:
    """Return the nearest enclosing namespace containing both `ns_a` and `ns_b` (ISO C++20 [namespace.udir])."""
    if not ns_a or not ns_b:
        return ""
    pa = ns_a.split("::")
    pb = ns_b.split("::")
    common: list[str] = []
    for x, y in zip(pa, pb):
        if x == y:
            common.append(x)
        else:
            break
    return "::".join(common)


def _enclosing_ns_of_stack(scope_stack: list[dict[str, Any]]) -> str:
    for sc in reversed(scope_stack):
        if sc["ns_key"] is not None:
            return sc["ns_key"]
    return ""


def _get_rev_using_reach(
    owner_ns: str,
    rev_ns_using: dict[str, list[str]],
    rev_reach_cache: dict[str, set[str]],
    rev_node_to_caches: dict[str, set[str]],
    bfs_steps: list[int] | None = None,
) -> set[str]:
    """Lazily compute `{src_ns : owner_ns is reachable from src_ns via >=0 ns_using_directives edges}` in O(V+E),
    registering visited nodes in `rev_node_to_caches` so future `_add_ns_using` updates stay O(1) amortized."""
    cached = rev_reach_cache.get(owner_ns)
    if cached is not None:
        return cached
    if bfs_steps is not None and bfs_steps[0] >= _MAX_USING_BFS_STEPS:
        return {owner_ns}
    reach: set[str] = {owner_ns}
    rev_node_to_caches.setdefault(owner_ns, set()).add(owner_ns)
    if owner_ns in rev_ns_using:
        queue = [owner_ns]
        q_i = 0
        while q_i < len(queue):
            if bfs_steps is not None:
                bfs_steps[0] += 1
                if bfs_steps[0] > _MAX_USING_BFS_STEPS:
                    break
            cur = queue[q_i]
            q_i += 1
            prev_list = rev_ns_using.get(cur, ())
            if bfs_steps is not None:
                bfs_steps[0] += len(prev_list)
                if bfs_steps[0] > _MAX_USING_BFS_STEPS:
                    break
            for prev in prev_list:
                if prev not in reach:
                    reach.add(prev)
                    rev_node_to_caches.setdefault(prev, set()).add(owner_ns)
                    queue.append(prev)
    rev_reach_cache[owner_ns] = reach
    return reach


def _lca_reaches_owner(
    lca_ns: str,
    owner_ns: str,
    scope_stack: list[dict[str, Any]],
    ns_using_directives: dict[str, list[str]],
    rev_reach_set: set[str],
) -> bool:
    """Return True iff `_iter_active_using_targets_for_lca(lca_ns, scope_stack, ns_using_directives)` visits `owner_ns`."""
    root_sc = scope_stack[0] if scope_stack else None
    ns_using_by_lca: dict[tuple[str, str], list[str]] | None = (
        root_sc.get("_ns_using_by_lca") if root_sc is not None else None
    )
    for sc in scope_stack:
        for target_ns, dir_lca in sc["using_ns"]:
            if dir_lca == lca_ns and target_ns in rev_reach_set:
                return True
        sc_ns = sc["ns_key"]
        if sc_ns is not None:
            if sc_ns == "" and lca_ns == "" and owner_ns != "":
                if "" in rev_reach_set:
                    return True
            elif ns_using_by_lca is not None:
                for target_ns in ns_using_by_lca.get((sc_ns, lca_ns), ()):
                    if target_ns in rev_reach_set:
                        return True
            else:
                for target_ns in ns_using_directives.get(sc_ns, ()):
                    if target_ns in rev_reach_set and _lca_namespace(sc_ns, target_ns) == lca_ns:
                        return True
    return False


def _iter_active_using_targets_for_lca(
    lca_ns: str,
    scope_stack: list[dict[str, Any]],
    ns_using_directives: dict[str, list[str]],
) -> list[str]:
    """Return transitively nominated namespaces whose LCA with the current scope equals `lca_ns` (precomputed LCA + cached O(1))."""
    root_sc = scope_stack[0] if scope_stack else None
    env_bfs_steps: list[int] | None = root_sc.get("_env_bfs_steps") if root_sc is not None else None
    if env_bfs_steps is not None and env_bfs_steps[0] >= _MAX_USING_BFS_STEPS:
        return []
    lca_cache: dict[Any, list[str]] | None = root_sc.get("_lca_cache") if root_sc is not None else None
    ns_using_by_lca: dict[tuple[str, str], list[str]] | None = (
        root_sc.get("_ns_using_by_lca") if root_sc is not None else None
    )
    cache_key: Any = None
    if lca_cache is not None:
        udir_ver = root_sc.get("_udir_ver")
        ver_val = udir_ver[0] if udir_ver is not None else 0
        ns_sig = tuple(sc["ns_key"] for sc in scope_stack if sc["ns_key"] is not None)
        local_sig = tuple(
            (target_ns, dir_lca)
            for sc in scope_stack
            if sc["using_ns"]
            for target_ns, dir_lca in sc["using_ns"]
        )
        cache_key = (lca_ns, ver_val, ns_sig, local_sig)
        cached = lca_cache.get(cache_key)
        if cached is not None:
            return cached
    seeds: list[str] = []
    for sc in scope_stack:
        for target_ns, dir_lca in sc["using_ns"]:
            if dir_lca == lca_ns:
                seeds.append(target_ns)
        sc_ns = sc["ns_key"]
        if sc_ns is not None:
            if ns_using_by_lca is not None:
                pre = ns_using_by_lca.get((sc_ns, lca_ns))
                if pre:
                    seeds.extend(pre)
            else:
                for target_ns in ns_using_directives.get(sc_ns, ()):
                    if _lca_namespace(sc_ns, target_ns) == lca_ns:
                        seeds.append(target_ns)
    if not seeds:
        if lca_cache is not None and cache_key is not None:
            lca_cache[cache_key] = []
        return []
    out: list[str] = []
    seen: set[str] = set()
    queue = list(seeds)
    q_i = 0
    while q_i < len(queue):
        if env_bfs_steps is not None:
            env_bfs_steps[0] += 1
            if env_bfs_steps[0] > _MAX_USING_BFS_STEPS:
                break
        cur = queue[q_i]
        q_i += 1
        if cur in seen:
            continue
        seen.add(cur)
        out.append(cur)
        nxt_list = ns_using_directives.get(cur, ())
        if env_bfs_steps is not None:
            env_bfs_steps[0] += len(nxt_list)
            if env_bfs_steps[0] > _MAX_USING_BFS_STEPS:
                break
        for nxt in nxt_list:
            if nxt not in seen:
                queue.append(nxt)
    if lca_cache is not None and cache_key is not None:
        lca_cache[cache_key] = out
    return out


def _lookup_direct_in_ns(ns_envs: dict[str, dict[str, str]], ns_key: str, name: str) -> str | None:
    """Look up a non-alias symbol directly declared in `ns_envs[ns_key]` (including `std` `_t`/`_v`)."""
    env = ns_envs.get(ns_key, {})
    val = env.get(name)
    if val is not None and not val.startswith("ns_alias:"):
        return val
    if ns_key == "std":
        if name.endswith("_t"):
            return "template_type"
        if name.endswith("_v"):
            return "template_var"
    return None


def _lookup_symbol(
    scope_stack: list[dict[str, Any]],
    name: str,
    ns_envs: dict[str, dict[str, str]] | None = None,
    ns_using_directives: dict[str, list[str]] | None = None,
) -> str | None:
    """ISO C++20 unqualified name lookup (`[basic.lookup.unqual]` + `[namespace.udir]`):
    Searches inner block & function params BEFORE consulting active `using namespace` directives at their LCA."""
    envs = ns_envs if ns_envs is not None else {}
    udirs = ns_using_directives if ns_using_directives is not None else {}
    root_sc = scope_stack[0] if scope_stack else None
    sym_names: set[str] | None = root_sc.get("_sym_names") if root_sc is not None else None
    sym_owners: dict[str, set[str]] | None = root_sc.get("_sym_owners") if root_sc is not None else None
    rev_ns_using: dict[str, list[str]] | None = root_sc.get("_rev_ns_using") if root_sc is not None else None
    rev_reach_cache: dict[str, set[str]] | None = root_sc.get("_rev_using_reach_cache") if root_sc is not None else None
    rev_node_to_caches: dict[str, set[str]] | None = root_sc.get("_rev_node_to_caches") if root_sc is not None else None
    env_bfs_steps: list[int] | None = root_sc.get("_env_bfs_steps") if root_sc is not None else None
    can_hit_using = (
        sym_names is None or name in sym_names or name.endswith("_t") or name.endswith("_v")
    )
    cand_sym_owners: list[str] | None = None
    if can_hit_using and sym_owners is not None and rev_ns_using is not None:
        raw_ow = sym_owners.get(name)
        is_std_tv = name.endswith("_t") or name.endswith("_v")
        if raw_ow:
            cand_sym_owners = list(raw_ow)
            if is_std_tv and "std" not in raw_ow:
                cand_sym_owners.append("std")
        elif is_std_tv:
            cand_sym_owners = ["std"]
        else:
            cand_sym_owners = []
    for sc in reversed(scope_stack):
        val = sc["symbols"].get(name)
        if val is not None and not val.startswith("ns_alias:"):
            return val
        ns_k = sc["ns_key"]
        if ns_k is not None and can_hit_using:
            if cand_sym_owners is not None and rev_ns_using is not None and rev_reach_cache is not None and rev_node_to_caches is not None:
                if not cand_sym_owners:
                    continue
                if len(cand_sym_owners) <= 16:
                    reachable_ow = [
                        ow
                        for ow in cand_sym_owners
                        if _lca_reaches_owner(
                            ns_k,
                            ow,
                            scope_stack,
                            udirs,
                            _get_rev_using_reach(ow, rev_ns_using, rev_reach_cache, rev_node_to_caches, env_bfs_steps),
                        )
                    ]
                    if not reachable_ow:
                        continue
                    if len(reachable_ow) == 1:
                        found = _lookup_direct_in_ns(envs, reachable_ow[0], name)
                        if found is not None:
                            return found
                        continue
            for target_ns in _iter_active_using_targets_for_lca(ns_k, scope_stack, udirs):
                found = _lookup_direct_in_ns(envs, target_ns, name)
                if found is not None:
                    return found
    return None


def _resolve_namespace_path(
    q_segs: list[str],
    is_global_rooted: bool,
    scope_stack: list[dict[str, Any]],
    ns_envs: dict[str, dict[str, str]],
    ns_using_directives: dict[str, list[str]],
    *,
    require_namespace: bool = False,
) -> str | None:
    """Resolve a C++ nested-name-specifier (`unit`, `::unit`, `b`, `outer::unit`, `std`) per ISO C++20:
    - If `is_global_rooted` (leading `::`), resolve `q_segs[0]` strictly in global `""`.
    - Otherwise resolve `q_segs[0]` from the INNERMOST visible scope outward (scoped `ns_alias:`, child
      namespaces/types of enclosing namespaces, and active `using namespace` directives at their LCA)."""
    if not q_segs:
        return ""
    if len(q_segs) > _MAX_CONTAINER_DEPTH:
        return None
    head_raw = q_segs[0]
    head = head_raw.split("<", 1)[0]
    head_spec = head_raw[len(head) :] if "<" in head_raw else ""
    cur: str | None = None
    real_ns = _get_real_namespaces(scope_stack)
    type_aliases = _get_type_aliases(scope_stack)
    spec_templates, partial_spec_templates = _get_spec_metadata(scope_stack)
    # ISO C++20 [basic.lookup.unqual] / [namespace.alias] / [namespace.udir]:
    # Unqualified single-segment namespace-name lookup ignores non-namespace declarations (e.g. an inner `struct Types`
    # or `using Root = ::Fake;` must NOT hide an enclosing/global `namespace Types` for `namespace Alias = Types;` or
    # `using namespace Types;`), whereas multi-segment `Root::Sub` DOES resolve class/type-alias prefixes first!
    single_unqual_ns_only = bool(require_namespace and not is_global_rooted and len(q_segs) == 1 and real_ns is not None)

    def _match_cand(cand_base: str, spec_suffix: str, *, ns_only: bool) -> str | None:
        if spec_suffix:
            if ns_only:
                return None
            # Resolve `cand_base` (either directly in `ns_envs` or via `type_aliases`)
            base_key: str | None = None
            if cand_base in ns_envs:
                base_key = cand_base
            elif type_aliases is not None and cand_base in type_aliases:
                base_key = _canon_type_alias(cand_base, type_aliases)
            if base_key is None:
                return None
            if base_key == _OPAQUE_TYPE_SCOPE:
                return _OPAQUE_TYPE_SCOPE
            # No specializations declared on `base_key` -> primary template scope is unambiguous!
            if base_key not in partial_spec_templates and base_key not in spec_templates:
                return base_key
            # Specializations exist: ONLY canonical single built-in args (e.g. `<void>`, `<int>`) can be matched
            # safely by syntax without risking scope-dependent typedef collisions (`Item`) or partial-spec pattern collisions (`T*`).
            if _is_canonical_single_builtin_spec(spec_suffix):
                exact_spec = f"{base_key}{spec_suffix}"
                if exact_spec in ns_envs:
                    return exact_spec
                if base_key not in partial_spec_templates and all(
                    _is_canonical_single_builtin_spec(sp_arg) for sp_arg in spec_templates.get(base_key, ())
                ):
                    return base_key
            # Declaration WAS found in this scope, but concrete specialization is indeterminate:
            # return `_OPAQUE_TYPE_SCOPE` so lookup STOPS here (never falls out to an outer same-named class/ns!).
            return _OPAQUE_TYPE_SCOPE
        if cand_base in ns_envs:
            if ns_only and real_ns is not None and cand_base not in real_ns:
                return None
            return cand_base
        if not ns_only and type_aliases is not None and cand_base in type_aliases:
            return _canon_type_alias(cand_base, type_aliases)
        return None

    root_sc = scope_stack[0] if scope_stack else None
    ns_child_owners: dict[str, set[str]] | None = root_sc.get("_ns_child_owners") if root_sc is not None else None
    rev_ns_using: dict[str, list[str]] | None = root_sc.get("_rev_ns_using") if root_sc is not None else None
    rev_reach_cache: dict[str, set[str]] | None = root_sc.get("_rev_using_reach_cache") if root_sc is not None else None
    rev_node_to_caches: dict[str, set[str]] | None = root_sc.get("_rev_node_to_caches") if root_sc is not None else None
    env_bfs_steps: list[int] | None = root_sc.get("_env_bfs_steps") if root_sc is not None else None
    head_owners = ns_child_owners.get(head) if ns_child_owners is not None else None

    def _match_in_target_ns(t_ns: str, seg_name: str, seg_spec: str, *, ns_only: bool) -> str | None:
        t_val = ns_envs.get(t_ns, {}).get(seg_name, "")
        if not seg_spec and t_val.startswith("ns_alias:"):
            return t_val[9:]
        cand_t = f"{t_ns}::{seg_name}" if t_ns else seg_name
        return _match_cand(cand_t, seg_spec, ns_only=ns_only)

    if is_global_rooted:
        g_val = ns_envs.get("", {}).get(head, "")
        if not head_spec and g_val.startswith("ns_alias:"):
            cur = g_val[9:]
        else:
            cur = _match_cand(head, head_spec, ns_only=False)
        if cur is None and (ns_child_owners is None or (head_owners and (len(head_owners) > 1 or "" not in head_owners))):
            used_fast = False
            if (
                head_owners is not None
                and len(head_owners) <= 16
                and rev_ns_using is not None
                and rev_reach_cache is not None
                and rev_node_to_caches is not None
            ):
                reachable_g = [
                    ow
                    for ow in head_owners
                    if ow != ""
                    and _lca_reaches_owner(
                        "",
                        ow,
                        scope_stack,
                        ns_using_directives,
                        _get_rev_using_reach(ow, rev_ns_using, rev_reach_cache, rev_node_to_caches, env_bfs_steps),
                    )
                ]
                if len(reachable_g) <= 1:
                    used_fast = True
                    if reachable_g:
                        cur = _match_in_target_ns(reachable_g[0], head, head_spec, ns_only=False)
            if not used_fast:
                for target_ns in _iter_active_using_targets_for_lca("", scope_stack, ns_using_directives):
                    matched = _match_in_target_ns(target_ns, head, head_spec, ns_only=False)
                    if matched is not None:
                        cur = matched
                        break
    else:
        for sc in reversed(scope_stack):
            # 1. Scoped namespace alias (`namespace b = ...;`) or block-scoped type alias (`using AliasT = ::Types;`)
            s_val = sc["symbols"].get(head, "")
            if not head_spec and s_val.startswith("ns_alias:"):
                cur = s_val[9:]
                break
            if not single_unqual_ns_only:
                lta = sc.get("local_type_aliases", {}).get(head)
                if lta is not None:
                    cur = _match_cand(lta, head_spec, ns_only=False) if head_spec else _canon_type_alias(lta, type_aliases)
                    break
            ns_k = sc["ns_key"]
            if ns_k is not None:
                # 2. Direct child namespace / class of this enclosing namespace (`outer::unit` beats global `unit`!)
                cand = f"{ns_k}::{head}" if ns_k else head
                matched = _match_cand(cand, head_spec, ns_only=single_unqual_ns_only)
                if matched is not None:
                    cur = matched
                    break
                # 3. Active `using namespace` directives whose LCA is `ns_k` (O(1) reverse-reachability avoids O(U*N)!)
                if ns_child_owners is None or (head_owners and (len(head_owners) > 1 or ns_k not in head_owners)):
                    used_fast = False
                    if (
                        head_owners is not None
                        and len(head_owners) <= 16
                        and rev_ns_using is not None
                        and rev_reach_cache is not None
                        and rev_node_to_caches is not None
                    ):
                        reachable_u = [
                            ow
                            for ow in head_owners
                            if _lca_reaches_owner(
                                ns_k,
                                ow,
                                scope_stack,
                                ns_using_directives,
                                _get_rev_using_reach(ow, rev_ns_using, rev_reach_cache, rev_node_to_caches, env_bfs_steps),
                            )
                        ]
                        if len(reachable_u) <= 1:
                            used_fast = True
                            if reachable_u:
                                cur = _match_in_target_ns(
                                    reachable_u[0], head, head_spec, ns_only=single_unqual_ns_only
                                )
                    if not used_fast:
                        for target_ns in _iter_active_using_targets_for_lca(ns_k, scope_stack, ns_using_directives):
                            matched2 = _match_in_target_ns(target_ns, head, head_spec, ns_only=single_unqual_ns_only)
                            if matched2 is not None:
                                cur = matched2
                                break
                    if cur is not None:
                        break

    if cur is None:
        return None

    # Follow remaining qualifier segments `q_segs[1:]` strictly inside `cur`
    for raw_seg in q_segs[1:]:
        if cur == _OPAQUE_TYPE_SCOPE:
            return None if require_namespace else _OPAQUE_TYPE_SCOPE
        seg = raw_seg.split("<", 1)[0]
        seg_spec = raw_seg[len(seg) :] if "<" in raw_seg else ""
        s_val = ns_envs.get(cur, {}).get(seg, "")
        if not seg_spec and s_val.startswith("ns_alias:"):
            cur = s_val[9:]
            continue
        cand = f"{cur}::{seg}" if cur else seg
        matched = _match_cand(cand, seg_spec, ns_only=False)
        if matched is not None:
            cur = matched
            continue
        # Follow `using namespace` directives inside `cur` (ISO C++20 [namespace.qual])
        found_next: str | None = None
        used_fast_seg = False
        if (
            ns_child_owners is not None
            and rev_ns_using is not None
            and rev_reach_cache is not None
            and rev_node_to_caches is not None
        ):
            seg_owners = ns_child_owners.get(seg)
            if not seg_owners or (len(seg_owners) == 1 and cur in seg_owners):
                return None
            if len(seg_owners) <= 16:
                reachable_seg = [
                    ow
                    for ow in seg_owners
                    if ow != cur
                    and cur in _get_rev_using_reach(ow, rev_ns_using, rev_reach_cache, rev_node_to_caches, env_bfs_steps)
                ]
                if len(reachable_seg) <= 1:
                    used_fast_seg = True
                    if reachable_seg:
                        found_next = _match_in_target_ns(reachable_seg[0], seg, seg_spec, ns_only=False)
        if not used_fast_seg and (env_bfs_steps is None or env_bfs_steps[0] < _MAX_USING_BFS_STEPS):
            seen_q: set[str] = {cur}
            queue_q = list(ns_using_directives.get(cur, ()))
            qq_i = 0
            while qq_i < len(queue_q):
                if env_bfs_steps is not None:
                    env_bfs_steps[0] += 1
                    if env_bfs_steps[0] > _MAX_USING_BFS_STEPS:
                        break
                t_ns = queue_q[qq_i]
                qq_i += 1
                if t_ns in seen_q:
                    continue
                seen_q.add(t_ns)
                matched2 = _match_in_target_ns(t_ns, seg, seg_spec, ns_only=False)
                if matched2 is not None:
                    found_next = matched2
                    break
                queue_q.extend(ns_using_directives.get(t_ns, ()))
        if found_next is None:
            return None
        cur = found_next
    if require_namespace:
        if real_ns is not None and cur not in real_ns:
            return None
    return cur


def _lookup_member_in_resolved_ns(
    ns_envs: dict[str, dict[str, str]],
    ns_using_directives: dict[str, list[str]],
    resolved_ns: str,
    name: str,
    scope_stack: list[dict[str, Any]] | None = None,
) -> str | None:
    """ISO C++20 qualified member lookup inside `resolved_ns` (falling back to transitive `using namespace` inside it)."""
    direct = _lookup_direct_in_ns(ns_envs, resolved_ns, name)
    if direct is not None:
        return direct
    if scope_stack:
        root_sc = scope_stack[0]
        sym_owners: dict[str, set[str]] | None = root_sc.get("_sym_owners")
        rev_ns_using: dict[str, list[str]] | None = root_sc.get("_rev_ns_using")
        rev_reach_cache: dict[str, set[str]] | None = root_sc.get("_rev_using_reach_cache")
        rev_node_to_caches: dict[str, set[str]] | None = root_sc.get("_rev_node_to_caches")
        if (
            sym_owners is not None
            and rev_ns_using is not None
            and rev_reach_cache is not None
            and rev_node_to_caches is not None
        ):
            env_bfs_steps: list[int] | None = root_sc.get("_env_bfs_steps")
            raw_ow = sym_owners.get(name)
            is_std_tv = name.endswith("_t") or name.endswith("_v")
            cand_ow: list[str] = list(raw_ow) if raw_ow else []
            if is_std_tv and (not raw_ow or "std" not in raw_ow):
                cand_ow.append("std")
            if not cand_ow:
                return None
            if len(cand_ow) <= 16:
                reachable_m = [
                    ow
                    for ow in cand_ow
                    if ow != resolved_ns
                    and resolved_ns in _get_rev_using_reach(ow, rev_ns_using, rev_reach_cache, rev_node_to_caches, env_bfs_steps)
                ]
                if not reachable_m:
                    return None
                if len(reachable_m) == 1:
                    return _lookup_direct_in_ns(ns_envs, reachable_m[0], name)
    env_bfs_m: list[int] | None = scope_stack[0].get("_env_bfs_steps") if scope_stack else None
    if env_bfs_m is not None and env_bfs_m[0] >= _MAX_USING_BFS_STEPS:
        return None
    seen: set[str] = {resolved_ns}
    queue = list(ns_using_directives.get(resolved_ns, ()))
    q_m = 0
    while q_m < len(queue):
        if env_bfs_m is not None:
            env_bfs_m[0] += 1
            if env_bfs_m[0] > _MAX_USING_BFS_STEPS:
                break
        cur = queue[q_m]
        q_m += 1
        if cur in seen:
            continue
        seen.add(cur)
        found = _lookup_direct_in_ns(ns_envs, cur, name)
        if found is not None:
            return found
        queue.extend(ns_using_directives.get(cur, ()))
    return None


def _strip_other_func_bodies_prefix(
    text: str,
    body_start: int,
    *,
    precomputed_spans: list[tuple[int, int, str, int]] | None = None,
) -> str:
    """Return `text[:body_start]` with bodies of other functions blanked to `{};` so their locals never leak."""
    spans = precomputed_spans if precomputed_spans is not None else _index_function_spans(text)
    if not spans:
        return text[:body_start]
    chunks: list[str] = []
    pos = 0
    for s_start, s_end, s_kind, s_id in sorted(spans, key=lambda x: x[0]):
        if s_id <= 0 or s_kind == "degraded":
            continue
        if s_start >= body_start:
            break
        if s_start < pos:
            continue
        chunks.append(text[pos:s_start])
        chunks.append("{};")
        pos = min(s_end, body_start)
    chunks.append(text[pos:body_start])
    return "".join(chunks)


def _record_template_decl(
    outer: str, tmpl_gt: int, env: dict[str, str], *, only_into: dict[str, str] | None = None
) -> tuple[str | None, bool, int, str | None] | None:
    """Classify the declaration immediately following `template <...>` as `template_type`, `template_func`, or `template_var`.
    If the template declares a class/struct/union, return `(tag_name, is_definition, next_idx, spec_args)` positioned directly
    at `{` (after any base-clause template arguments) or `;` (for forward declarations); otherwise return `None`."""
    target = only_into if only_into is not None else env
    n = len(outer)
    j = tmpl_gt + 1
    while j < n and outer[j].isspace():
        j += 1
    # Skip optional C++20 `requires` clause on the template header
    if outer[j : j + 8] == "requires" and (j + 8 >= n or not (outer[j + 8].isalnum() or outer[j + 8] == "_")):
        j += 8
        while j < n:
            while j < n and outer[j].isspace():
                j += 1
            if j >= n:
                return None
            if outer[j] == "(":
                cl = _skip_balanced_forward(outer, j, "(", ")")
                if cl < 0:
                    return None
                j = cl + 1
            elif outer[j : j + 8] == "requires" and (j + 8 >= n or not (outer[j + 8].isalnum() or outer[j + 8] == "_")):
                j += 8
                while j < n and outer[j].isspace():
                    j += 1
                if j < n and outer[j] == "(":
                    cl = _skip_balanced_forward(outer, j, "(", ")")
                    if cl < 0:
                        return None
                    j = cl + 1
                    while j < n and outer[j].isspace():
                        j += 1
                if j < n and outer[j] == "{":
                    cl = _skip_balanced_forward(outer, j, "{", "}")
                    if cl < 0:
                        return None
                    j = cl + 1
            else:
                m_id = _IDENT_AT_RE.match(outer, j)
                if not m_id:
                    break
                j = m_id.end()
                while j < n and outer[j].isspace():
                    j += 1
                if j < n and outer[j] == "<":
                    gt2 = _skip_template_angle_forward(outer, j)
                    if gt2 < 0:
                        return None
                    j = gt2 + 1
            while j < n and outer[j].isspace():
                j += 1
            if outer[j : j + 2] in ("&&", "||"):
                j += 2
                continue
            break
    while j < n and outer[j].isspace():
        j += 1
    if j >= n:
        return None
    # 1. Class / struct / union template (reuse `_parse_tag_type_header` to skip attributes, specialization args, and base clauses!)
    parsed_tag = _parse_tag_type_header(outer, j)
    if parsed_tag is not None:
        tag_name, is_def, _, next_idx, spec_args = parsed_tag
        if tag_name and spec_args is None:
            target[tag_name] = "template_type"
        return tag_name, is_def, next_idx, spec_args
    # 2. Alias template (`template <...> using Name = ...`)
    m_using = _USING_ALIAS_AT_RE.match(outer, j)
    if m_using:
        target[m_using.group(1)] = "template_type"
        return None
    # 3. Function template vs Variable template: scan until top-level `;`, `{`, `=`, or `(` (after declarator name)
    p_d = b_d = c_d = a_d = 0
    last_ident: str | None = None
    k = j
    while k < n:
        ch = outer[k]
        if ch.isspace():
            k += 1
            continue
        if ch == "<" and p_d == 0 and b_d == 0 and c_d == 0:
            gt = _skip_template_angle_forward(outer, k)
            if gt >= 0:
                k = gt + 1
                continue
        if ch == "[" and k + 1 < n and outer[k + 1] == "[":
            cl = outer.find("]]", k + 2)
            if cl >= 0:
                k = cl + 2
                continue
        if ch == "(":
            if p_d == 0 and b_d == 0 and c_d == 0 and last_ident and last_ident not in ("decltype", "alignas", "noexcept"):
                target[last_ident] = "template_func"
                return
            cl = _skip_balanced_forward(outer, k, "(", ")")
            if cl < 0:
                return
            k = cl + 1
            continue
        if ch in ("=", "{", ";"):
            if last_ident:
                target[last_ident] = "template_var"
            return
        if ch == ":" and k + 1 < n and outer[k + 1] == ":":
            k += 2
            continue
        if ch.isalpha() or ch == "_":
            m_w = _IDENT_AT_RE.match(outer, k)
            if m_w:
                w = m_w.group(0)
                if w not in _DECL_SPEC_KEYWORDS and w not in _RVALUE_REF_TYPE_KEYWORDS and w != "operator":
                    last_ident = w
                k = m_w.end()
                continue
        k += 1


def _build_std_namespace_env() -> dict[str, str]:
    env: dict[str, str] = {}
    for pt in _STD_PLAIN_TYPES:
        env[pt] = "type"
    for tt in _STD_TEMPLATE_TYPES | _STD_TEMPLATE_ALIAS_TYPES:
        env[tt] = "template_type"
    for tv in _STD_TEMPLATE_VARS:
        env[tv] = "template_var"
    for tf in _STD_TEMPLATE_FUNCS:
        env[tf] = "template_func"
    return env


def _skip_cpp_attr_specifier(text: str, pos: int) -> int:
    """If a C++11/17/20 attribute-specifier `[ [ ... ] ]` (allowing whitespace/stripped comments between
    the two `[` tokens and between the two `]` tokens per ISO C++20 [dcl.attr.grammar]) starts at `pos`,
    return the index immediately after its outer closing `]`; otherwise return -1."""
    n = len(text)
    if pos >= n or text[pos] != "[":
        return -1
    p = pos + 1
    while p < n and text[p].isspace():
        p += 1
    if p >= n or text[p] != "[":
        return -1
    cl_inner = _skip_balanced_forward(text, p, "[", "]")
    if cl_inner < 0:
        return -1
    q = cl_inner + 1
    while q < n and text[q].isspace():
        q += 1
    if q >= n or text[q] != "]":
        return -1
    return q + 1


_ALIGNAS_AT_RE = re.compile(r"alignas\s*\(")
_USING_ALIAS_AT_RE = re.compile(r"using\s+([A-Za-z_][A-Za-z0-9_]*)\s*=")
_USING_NS_AT_RE = re.compile(
    r"using\s+namespace\s+(::\s*)?([A-Za-z_][A-Za-z0-9_]*(?:\s*::\s*[A-Za-z_][A-Za-z0-9_]*)*)\s*;"
)
_LOCAL_TAG_AT_RE = re.compile(
    r"(?:struct|class|union|enum(?:\s+(?:class|struct))?)\s+"
    r"(?:(?:\[\[[^\]]*\]\]|alignas\s*\([^)]*\))\s+)*"
    r"([A-Za-z_][A-Za-z0-9_]*)\b"
)
_INLINE_NS_AT_RE = re.compile(r"inline\s+namespace\b")


def _skip_leading_decl_attrs(text: str, pos: int) -> int:
    """Skip leading whitespace, C++ `[ [ ... ] ]` attributes, and `alignas(...)` specifiers at declaration start."""
    n = len(text)
    k = pos
    while k < n:
        while k < n and text[k].isspace():
            k += 1
        if k >= n:
            return k
        ch = text[k]
        if ch == "[":
            next_k = _skip_cpp_attr_specifier(text, k)
            if next_k >= 0:
                k = next_k
                continue
            return k
        if ch == "a":
            m_al = _ALIGNAS_AT_RE.match(text, k)
            if m_al:
                cl = _skip_balanced_forward(text, m_al.end() - 1, "(", ")")
                if cl >= 0:
                    k = cl + 1
                    continue
                return k
        break
    return k


def _read_qualified_prefix_backward(text: str, before_word: int) -> tuple[bool, bool, list[str], bool]:
    """Check if `::` precedes the identifier whose `before` index is `before_word`.

    Returns `(is_qualified, is_global_rooted, qualifier_segments, ends_with_template_gt)`:
    - `bios::pick` -> `(True, False, ["bios"], False)`
    - `::bios::pick` -> `(True, True, ["bios"], False)`
    - `::pick` -> `(True, True, [], False)` (explicit global scope `::`)
    - `Traits<int>::type` -> `(True, False, ["Traits"], True)`
    - `pick` -> `(False, False, [], False)`
    """
    b = before_word
    while b >= 0 and text[b].isspace():
        b -= 1
    if b < 1 or text[b - 1 : b + 1] != "::":
        return False, False, [], False
    segs: list[str] = []
    ends_with_gt = False
    is_global_rooted = False
    cur = b - 2
    first_seg = True
    while True:
        while cur >= 0 and text[cur].isspace():
            cur -= 1
        if cur < 0:
            is_global_rooted = True
            break
        if text[cur] == ">" and not (cur > 0 and text[cur - 1] == "-"):
            open_a = _skip_balanced_backward(text, cur, "<", ">")
            if open_a < 0:
                break
            if first_seg:
                ends_with_gt = True
            norm_args = _normalize_template_args(text[open_a : cur + 1])
            w, prev_idx = _read_word_backward(text, open_a - 1)
            if not w:
                break
            segs.append(f"{w}{norm_args}")
            cur = prev_idx
        elif text[cur].isalnum() or text[cur] == "_":
            w, prev_idx = _read_word_backward(text, cur)
            if not w or w[0].isdigit() or w in _CPP_NON_QUALIFIER_KEYWORDS:
                is_global_rooted = True
                break
            segs.append(w)
            cur = prev_idx
        else:
            is_global_rooted = True
            break
        first_seg = False
        while cur >= 0 and text[cur].isspace():
            cur -= 1
        if cur >= 1 and text[cur - 1 : cur + 1] == "::":
            cur -= 2
            continue
        break
    segs.reverse()
    return True, is_global_rooted, segs, ends_with_gt


def _lookup_qualified_symbol(
    text: str,
    word: str,
    before_word: int,
    scope_stack: list[dict[str, Any]],
    ns_envs: dict[str, dict[str, str]],
    ns_using_directives: dict[str, list[str]],
) -> tuple[bool, str | None]:
    """Resolve `word` (possibly `unit::word`, `::unit::word`, `b::word`, `::word`), returning `(is_qualified, kind)`.
    Uses relative-first namespace lookup for non-global-rooted qualifiers and NEVER falls back to local vars."""
    is_qual, is_global_rooted, q_segs, ends_gt = _read_qualified_prefix_backward(text, before_word)
    if not is_qual:
        return False, _lookup_symbol(scope_stack, word, ns_envs, ns_using_directives)
    resolved = _resolve_namespace_path(q_segs, is_global_rooted, scope_stack, ns_envs, ns_using_directives)
    if resolved == _OPAQUE_TYPE_SCOPE:
        return True, None
    if resolved is not None:
        member = _lookup_member_in_resolved_ns(ns_envs, ns_using_directives, resolved, word, scope_stack)
        if member is not None:
            return True, member
    if ends_gt:
        if word == "value":
            return True, "value"
        if word in ("type", "value_type", "reference", "const_reference", "pointer", "iterator"):
            return True, "type"
    return True, None


def _find_namespace_header_end(text: str, start: int, *, stop_on_eq: bool = True) -> tuple[str, int]:
    """Scan forward from right after `namespace`, respecting balanced `[]` and `()`,
    and return the first depth-0 delimiter in `('=', '{', ';', '}')` (or `('{', ';', '}')` when `stop_on_eq=False`)."""
    n = len(text)
    b_d = 0
    p_d = 0
    delims = ("=", "{", ";", "}") if stop_on_eq else ("{", ";", "}")
    i = start
    while i < n:
        ch = text[i]
        if ch == "[":
            b_d += 1
        elif ch == "]":
            b_d = max(0, b_d - 1)
        elif ch == "(":
            p_d += 1
        elif ch == ")":
            p_d = max(0, p_d - 1)
        elif b_d == 0 and p_d == 0 and ch in delims:
            return ch, i
        i += 1
    return "", n


def _parse_namespace_alias(text: str, ns_pos: int) -> tuple[str, bool, list[str], int] | None:
    """Parse exact ISO C++20 `[namespace.alias]`: `namespace <ident> = [::] <ident> (:: <ident>)* ;`.
    Rejects truncated targets (e.g. `::api::;`), missing `;`, extra tokens, or reserved C++20 keywords.
    Returns `(alias_name, is_global, raw_segs, end_after_semi)` or `None`."""
    n = len(text)
    if not text.startswith("namespace", ns_pos):
        return None
    p = ns_pos + len("namespace")
    if p >= n or not text[p].isspace():
        return None
    while p < n and text[p].isspace():
        p += 1
    m_alias = _IDENT_AT_RE.match(text, p)
    if not m_alias:
        return None
    alias_name = m_alias.group(0)
    if alias_name in _ISO_CPP20_KEYWORDS:
        return None
    p = m_alias.end()
    while p < n and text[p].isspace():
        p += 1
    if p >= n or text[p] != "=":
        return None
    p += 1
    while p < n and text[p].isspace():
        p += 1
    is_g = False
    if text[p : p + 2] == "::":
        is_g = True
        p += 2
        while p < n and text[p].isspace():
            p += 1
    raw_segs: list[str] = []
    while True:
        m_seg = _IDENT_AT_RE.match(text, p)
        if not m_seg:
            return None
        seg = m_seg.group(0)
        if seg in _ISO_CPP20_KEYWORDS:
            return None
        raw_segs.append(seg)
        if len(raw_segs) > _MAX_CONTAINER_DEPTH:
            return None
        p = m_seg.end()
        while p < n and text[p].isspace():
            p += 1
        if text[p : p + 2] == "::":
            p += 2
            while p < n and text[p].isspace():
                p += 1
            continue
        break
    if p >= n or text[p] != ";":
        return None
    return alias_name, is_g, raw_segs, p + 1


def _parse_namespace_header(header: str, is_inline_ns: bool) -> tuple[bool, tuple[tuple[bool, str], ...]]:
    """Parse exact ISO C++20 `[namespace.def]` header (slice between `namespace` and `{`):
    - Unnamed: `[inline] namespace [attr...] {`
    - Single-segment: `[inline] namespace [attr...] <ident> {` (supports scoped attrs like `[[gnu::visibility("default")]]`)
    - Nested: `namespace <ident> (:: [inline] <ident>)+ {` (no leading `inline` or `[[attr]]` per C++20)."""
    end = len(header)
    p = 0
    saw_attr = False
    while True:
        while p < end and header[p].isspace():
            p += 1
        if p < end and header[p] == "[":
            next_p = _skip_cpp_attr_specifier(header, p)
            if next_p < 0:
                return False, ()
            saw_attr = True
            p = next_p
            continue
        break
    if p >= end:
        return True, ()
    m_first = _IDENT_AT_RE.match(header, p)
    if not m_first:
        return False, ()
    first_ident = m_first.group(0)
    if first_ident in _ISO_CPP20_KEYWORDS:
        return False, ()
    p = m_first.end()
    while p < end and header[p].isspace():
        p += 1
    if p >= end:
        return True, ((is_inline_ns, first_ident),)
    if header[p : p + 2] != "::":
        return False, ()
    if is_inline_ns or saw_attr:
        return False, ()
    segs: list[tuple[bool, str]] = [(False, first_ident)]
    while p < end:
        if header[p : p + 2] != "::":
            return False, ()
        p += 2
        while p < end and header[p].isspace():
            p += 1
        m_seg = _IDENT_AT_RE.match(header, p)
        if not m_seg:
            return False, ()
        seg_inl = False
        if m_seg.group(0) == "inline":
            seg_inl = True
            p = m_seg.end()
            while p < end and header[p].isspace():
                p += 1
            m_seg = _IDENT_AT_RE.match(header, p)
            if not m_seg:
                return False, ()
        seg_name = m_seg.group(0)
        if seg_name in _ISO_CPP20_KEYWORDS:
            return False, ()
        segs.append((seg_inl, seg_name))
        if len(segs) > _MAX_CONTAINER_DEPTH:
            return False, ()
        p = m_seg.end()
        while p < end and header[p].isspace():
            p += 1
    return True, tuple(segs)


_TAG_LEADING_SPECS = frozenset(
    {
        "typedef",
        "static",
        "extern",
        "inline",
        "constexpr",
        "constinit",
        "consteval",
        "thread_local",
        "mutable",
        "register",
        "const",
        "volatile",
    }
)


def _find_base_clause_end(text: str, start: int) -> tuple[str, int]:
    """Scan a C++20 class base-clause, enum underlying-type clause, or friend declaration,
    skipping balanced `()`, `[]`, and `<...>` template argument lists (including `{}` inside
    template args like `Base<[]{ return 1; }>` or `Base<Opt{1}>`), returning the first top-level `{`, `;`, or `}`."""
    n = len(text)
    b_d = 0
    p_d = 0
    i = start
    while i < n:
        ch = text[i]
        if ch == "[":
            b_d += 1
        elif ch == "]":
            b_d = max(0, b_d - 1)
        elif ch == "(":
            p_d += 1
        elif ch == ")":
            p_d = max(0, p_d - 1)
        elif b_d == 0 and p_d == 0:
            if ch == "<":
                gt = _skip_template_angle_forward(text, i)
                if gt >= 0:
                    i = gt + 1
                    continue
            if ch in ("{", ";", "}"):
                return ch, i
        i += 1
    return "", n


def _parse_tag_type_header(text: str, pos: int) -> tuple[str | None, bool, bool, int, str | None] | None:
    """Parse a C/C++20 `struct`/`class`/`union`/`enum` declaration header starting at `pos`
    (supporting optional leading `typedef`/storage/cv specifiers, attributes, unnamed tags, template
    specialization args, `final`, and base-clauses / enum underlying types).
    Returns `(tag_name, is_definition, had_typedef, next_idx, spec_args)` where `next_idx` points to `{`
    (for definitions) or `;` (for forward declarations), or `None` if not a tag definition/forward-decl."""
    n = len(text)
    p = pos
    had_typedef = False
    while p < n:
        p = _skip_leading_decl_attrs(text, p)
        if p >= n:
            return None
        m_sp = _IDENT_AT_RE.match(text, p)
        if m_sp and m_sp.group(0) in _TAG_LEADING_SPECS:
            if m_sp.group(0) == "typedef":
                had_typedef = True
            p = m_sp.end()
            continue
        break
    if p >= n:
        return None
    m_kw = _IDENT_AT_RE.match(text, p)
    if not m_kw or m_kw.group(0) not in ("struct", "class", "union", "enum"):
        return None
    tag_kw = m_kw.group(0)
    p = m_kw.end()
    if tag_kw == "enum":
        while p < n and text[p].isspace():
            p += 1
        m_ec = _IDENT_AT_RE.match(text, p)
        if m_ec and m_ec.group(0) in ("class", "struct"):
            p = m_ec.end()
    p = _skip_leading_decl_attrs(text, p)
    tag_name: str | None = None
    spec_args: str | None = None
    m_name = _IDENT_AT_RE.match(text, p)
    if m_name and m_name.group(0) not in _ISO_CPP20_KEYWORDS:
        tag_name = m_name.group(0)
        p = m_name.end()
        while p < n and text[p].isspace():
            p += 1
        # Optional template specialization argument list (`struct Types<void>`, `struct Types<T*> : Base<...> {`)
        if p < n and text[p] == "<":
            gt = _skip_template_angle_forward(text, p)
            if gt < 0:
                return None
            spec_args = _normalize_template_args(text[p : gt + 1])
            p = gt + 1
            while p < n and text[p].isspace():
                p += 1
        m_fin = _IDENT_AT_RE.match(text, p)
        if m_fin and m_fin.group(0) == "final":
            p = m_fin.end()
            while p < n and text[p].isspace():
                p += 1
    if p >= n:
        return None
    if text[p] == ";":
        return tag_name, False, had_typedef, p, spec_args
    if text[p] == "{":
        return tag_name, True, had_typedef, p, spec_args
    if text[p] == ":":
        delim, delim_pos = _find_base_clause_end(text, p + 1)
        if delim == "{":
            return tag_name, True, had_typedef, delim_pos, spec_args
        if delim == ";":
            return tag_name, False, had_typedef, delim_pos, spec_args
    return None


def _resolve_type_alias_target(
    type_expr: str,
    scope_stack: list[dict[str, Any]],
    ns_envs: dict[str, dict[str, str]],
    ns_using_directives: dict[str, list[str]],
) -> str | None:
    """Resolve a C++ type-id on the RHS of `using Alias = <type_expr>;` or LHS of `typedef <type_expr> Alias;`
    to its member-scope key (handling leading/trailing `const`/`volatile`, `typename`, elaborated `struct`/`class`,
    and per-segment `<...>` template args such as `const ::Fake`, `::Types<int>`, `::Outer<int>::Nested`).
    Returns `None` for non-class types, pointers/references, or namespaces."""
    s = type_expr.strip()
    if not s:
        return None
    n = len(s)
    p = 0
    # Strip leading attributes and cv/elaborated-type/typename qualifiers
    while p < n:
        p = _skip_leading_decl_attrs(s, p)
        if p >= n:
            return None
        m_q = _IDENT_AT_RE.match(s, p)
        if m_q and m_q.group(0) in ("const", "volatile", "typename", "struct", "class", "union", "enum"):
            p = m_q.end()
            continue
        break
    if p >= n:
        return None
    is_g = False
    if s[p : p + 2] == "::":
        is_g = True
        p += 2
        while p < n and s[p].isspace():
            p += 1
    segs: list[str] = []
    while True:
        m_seg = _IDENT_AT_RE.match(s, p)
        if not m_seg:
            return None
        w = m_seg.group(0)
        if w == "template" and segs:
            p = m_seg.end()
            while p < n and s[p].isspace():
                p += 1
            m_seg = _IDENT_AT_RE.match(s, p)
            if not m_seg:
                return None
            w = m_seg.group(0)
        if w in _ISO_CPP20_KEYWORDS:
            return None
        p = m_seg.end()
        while p < n and s[p].isspace():
            p += 1
        seg_full = w
        if p < n and s[p] == "<":
            gt = _skip_template_angle_forward(s, p)
            if gt < 0:
                return None
            seg_full = f"{w}{_normalize_template_args(s[p : gt + 1])}"
            p = gt + 1
            while p < n and s[p].isspace():
                p += 1
        segs.append(seg_full)
        if s[p : p + 2] == "::":
            p += 2
            while p < n and s[p].isspace():
                p += 1
            continue
        break
    # Allow only trailing `const`/`volatile` qualifiers (reject pointers `*`, references `&`, arrays `[`)
    while p < n:
        while p < n and s[p].isspace():
            p += 1
        if p >= n:
            break
        m_tr = _IDENT_AT_RE.match(s, p)
        if m_tr and m_tr.group(0) in ("const", "volatile"):
            p = m_tr.end()
            continue
        return None
    resolved = _resolve_namespace_path(segs, is_g, scope_stack, ns_envs, ns_using_directives, require_namespace=False)
    real_ns = _get_real_namespaces(scope_stack)
    if resolved is not None and (real_ns is None or resolved not in real_ns):
        return resolved
    return None


def _try_parse_local_decl(
    text: str,
    pos: int,
    scope_stack: list[dict[str, Any]],
    ns_envs: dict[str, dict[str, str]],
    ns_using_directives: dict[str, list[str]],
) -> bool:
    """If a local C++ declaration (`using`, `using namespace`, `namespace alias`, `typedef`, `struct`/`class`/`enum`,
    or variable declaration — including leading `[[...]]` attributes / `alignas(...)`) starts at `pos`, record
    the binding strictly in `scope_stack[-1]` (using-directives kept separate from direct declarations!)."""
    n = len(text)
    ws_start = pos
    while ws_start < n and text[ws_start].isspace():
        ws_start += 1
    pos = _skip_leading_decl_attrs(text, ws_start)
    had_leading_attr = pos > ws_start
    if pos >= n:
        return False
    cur_scope_obj = scope_stack[-1]
    cur_symbols: dict[str, str] = cur_scope_obj["symbols"]

    starts_global_qual = text[pos : pos + 2] == "::"
    if not starts_global_qual and not (text[pos].isalpha() or text[pos] == "_"):
        return False
    w0 = ""
    if not starts_global_qual:
        m_first = _IDENT_AT_RE.match(text, pos)
        if not m_first:
            return False
        w0 = m_first.group(0)
        # Local namespace alias: `namespace b = target;` (attributes/alignas before `namespace` are ill-formed in C++20)
        if w0 == "namespace":
            if had_leading_attr:
                return False
            parsed_alias = _parse_namespace_alias(text, pos)
            if parsed_alias is not None:
                alias_name, is_g, raw_segs, _ = parsed_alias
                resolved = _resolve_namespace_path(
                    raw_segs, is_g, scope_stack, ns_envs, ns_using_directives, require_namespace=True
                )
                if resolved is not None:
                    cur_symbols[alias_name] = f"ns_alias:{resolved}"
                    return True
                return False
            return False
        if w0 in _NON_DECL_START_KEYWORDS:
            return False

    # 1. Local `using` forms:
    #    - `using T = ...;` (type alias -> direct symbol in cur_scope)
    #    - `using namespace X;` (using-directive -> recorded in `cur_scope["using_ns"]` at LCA, NEVER copies over params!)
    #    - `using X::T;` (using-declaration -> direct symbol in cur_scope, shadows outer params/globals!)
    if w0 == "using":
        m_u = _USING_ALIAS_AT_RE.match(text, pos)
        if m_u:
            ua_name = m_u.group(1)
            cur_symbols[ua_name] = "type"
            u_delim, u_end = _find_base_clause_end(text, m_u.end())
            if u_delim == ";":
                ua_target = _resolve_type_alias_target(
                    text[m_u.end() : u_end], scope_stack, ns_envs, ns_using_directives
                )
                if ua_target is not None:
                    cur_scope_obj["local_type_aliases"][ua_name] = ua_target
            return True
        m_uns = _USING_NS_AT_RE.match(text, pos)
        if m_uns:
            is_g = bool(m_uns.group(1))
            raw_segs = [s.strip() for s in m_uns.group(2).split("::") if s.strip()]
            target_ns = _resolve_namespace_path(
                raw_segs, is_g, scope_stack, ns_envs, ns_using_directives, require_namespace=True
            )
            if target_ns is not None:
                encl_ns = _enclosing_ns_of_stack(scope_stack)
                lca = _lca_namespace(encl_ns, target_ns)
                entry_u = (target_ns, lca)
                u_seen = cur_scope_obj.setdefault("_using_ns_set", set())
                if entry_u not in u_seen:
                    u_seen.add(entry_u)
                    cur_scope_obj["using_ns"].append(entry_u)
                return True
            return False
        semi = text.find(";", pos)
        if semi > pos:
            using_body = text[pos + 5 : semi]
            imported = False
            for item in _split_top_level_commas(using_body):
                item_s = re.sub(r"^typename\s+", "", item.strip())
                m_ud = re.fullmatch(
                    r"(::\s*)?((?:[A-Za-z_][A-Za-z0-9_]*\s*::\s*)*)([A-Za-z_][A-Za-z0-9_]*)",
                    item_s,
                )
                if m_ud and (m_ud.group(1) or m_ud.group(2)):
                    is_g = bool(m_ud.group(1))
                    q_segs = [s.strip() for s in m_ud.group(2).split("::") if s.strip()]
                    uname = m_ud.group(3)
                    resolved = _resolve_namespace_path(q_segs, is_g, scope_stack, ns_envs, ns_using_directives)
                    if resolved is not None:
                        sym = _lookup_member_in_resolved_ns(ns_envs, ns_using_directives, resolved, uname, scope_stack)
                        if sym is not None:
                            cur_symbols[uname] = sym
                            imported = True
            return imported
        return False

    # 2. Local `typedef ... Name;`
    if w0 == "typedef":
        m_td = _TYPEDEF_RE.match(text, pos)
        if m_td:
            ta_name = m_td.group(1)
            cur_symbols[ta_name] = "type"
            type_lhs = text[pos + len("typedef") : m_td.start(1)]
            ta_target = _resolve_type_alias_target(type_lhs, scope_stack, ns_envs, ns_using_directives)
            if ta_target is not None:
                cur_scope_obj["local_type_aliases"][ta_name] = ta_target
            return True
        return False

    # 3. Local `struct`/`class`/`union`/`enum` definition OR elaborated variable declaration (`struct S v;`)
    if w0 in ("struct", "class", "union", "enum"):
        m_tag = _LOCAL_TAG_AT_RE.match(text, pos)
        if not m_tag:
            return False
        tag_name = m_tag.group(1)
        after = m_tag.end()
        while after < n and text[after].isspace():
            after += 1
        if after < n and (text[after] in ("{", ":", ";") or text[after : after + 5] == "final"):
            cur_symbols[tag_name] = "type"
            return True
        # Otherwise fall through to elaborated variable declaration (`struct Foo x = ...;`)
        k = after
    else:
        # 4. General variable declaration: `[decl-specs...] <known-type> [*|&|&&|const|volatile]* <var>[=|(|\{|;|,]`
        k = pos
        saw_type = False
        while k < n:
            k = _skip_leading_decl_attrs(text, k)
            if k >= n:
                return False
            has_leading_colons = text[k : k + 2] == "::"
            if has_leading_colons:
                if saw_type:
                    break
                k_after_cc = k + 2
                while k_after_cc < n and text[k_after_cc].isspace():
                    k_after_cc += 1
                m_w = _IDENT_AT_RE.match(text, k_after_cc)
            else:
                m_w = _IDENT_AT_RE.match(text, k)
            if not m_w:
                break
            w = m_w.group(0)
            if not has_leading_colons and w in _DECL_SPEC_KEYWORDS:
                if w in ("unsigned", "signed", "long", "short"):
                    saw_type = True
                k = m_w.end()
                continue
            if not has_leading_colons and w == "decltype":
                k2 = m_w.end()
                while k2 < n and text[k2].isspace():
                    k2 += 1
                if k2 < n and text[k2] == "(":
                    cl = _skip_balanced_forward(text, k2, "(", ")")
                    if cl < 0:
                        return False
                    saw_type = True
                    k = cl + 1
                    break
                return False
            if saw_type:
                # Already have a base type (e.g. `unsigned int`) -> check if `w` continues built-in type (`int`/`long`)
                if not has_leading_colons and w in _RVALUE_REF_TYPE_KEYWORDS and w != "auto":
                    k = m_w.end()
                    continue
                break
            # Resolve possibly namespace-qualified type name (`std::pair<int,int>`, `other::T`, `::T`, `bool`, `auto`)
            q_parts = [w]
            k2 = m_w.end()
            while True:
                kt = k2
                while kt < n and text[kt].isspace():
                    kt += 1
                if text[kt : kt + 2] == "::":
                    kt += 2
                    while kt < n and text[kt].isspace():
                        kt += 1
                    m_q = _IDENT_AT_RE.match(text, kt)
                    if not m_q:
                        break
                    q_parts.append(m_q.group(0))
                    k2 = m_q.end()
                    continue
                break
            base_name = q_parts[-1]
            if has_leading_colons or len(q_parts) > 1:
                resolved = _resolve_namespace_path(
                    q_parts[:-1], has_leading_colons, scope_stack, ns_envs, ns_using_directives
                )
                sym = (
                    _lookup_member_in_resolved_ns(ns_envs, ns_using_directives, resolved, base_name, scope_stack)
                    if resolved is not None
                    else None
                )
            else:
                sym = _lookup_symbol(scope_stack, base_name, ns_envs, ns_using_directives)
            kt = k2
            while kt < n and text[kt].isspace():
                kt += 1
            if kt < n and text[kt] == "<":
                if sym != "template_type":
                    return False
                gt = _skip_template_angle_forward(text, kt)
                if gt < 0:
                    return False
                k = gt + 1
                # Optional trailing `::type`
                kt2 = k
                while kt2 < n and text[kt2].isspace():
                    kt2 += 1
                if text[kt2 : kt2 + 2] == "::":
                    kt2 += 2
                    while kt2 < n and text[kt2].isspace():
                        kt2 += 1
                    m_sub = _IDENT_AT_RE.match(text, kt2)
                    if m_sub:
                        k = m_sub.end()
                saw_type = True
                break
            if sym != "type":
                return False
            saw_type = True
            k = k2
            continue
        if not saw_type:
            return False

    # Parse one or more comma-separated declarators up to `;` (or `)` in `if`/`for` condition)
    found_any = False
    while k < n:
        # Skip pointer/ref/cv/attribute qualifiers before declarator identifier
        while k < n:
            k = _skip_leading_decl_attrs(text, k)
            if k >= n:
                return found_any
            if text[k] in ("*", "&"):
                k += 1
                continue
            m_cv = _IDENT_AT_RE.match(text, k)
            if m_cv and m_cv.group(0) in ("const", "volatile"):
                k = m_cv.end()
                continue
            break
        if k >= n:
            return found_any
        # C++17 structured binding `auto [a, b] = ...;`
        if text[k] == "[":
            cl = _skip_balanced_forward(text, k, "[", "]")
            if cl < 0:
                return found_any
            for m_b in _IDENT_AT_RE.finditer(text[k + 1 : cl]):
                cur_symbols[m_b.group(0)] = "value"
                found_any = True
            return found_any
        m_var = _IDENT_AT_RE.match(text, k)
        if not m_var:
            return found_any
        vname = m_var.group(0)
        if vname in _NON_DECL_START_KEYWORDS:
            return found_any
        k = m_var.end()
        while k < n and text[k].isspace():
            k += 1
        # Must be followed by a declarator terminator/initializer (rejects `Foo{...}` which had no `vname`!)
        if k >= n or text[k] not in ("=", "{", "(", ";", ",", "[", ")"):
            return found_any
        cur_symbols[vname] = "value"
        found_any = True
        # Skip initializer / array dimensions to reach `,` (next declarator) or `;` / `)`
        p_d = b_d = c_d = 0
        while k < n:
            ch = text[k]
            if ch == "(":
                p_d += 1
            elif ch == ")":
                if p_d == 0 and b_d == 0 and c_d == 0:
                    return found_any
                p_d = max(0, p_d - 1)
            elif ch == "[":
                b_d += 1
            elif ch == "]":
                b_d = max(0, b_d - 1)
            elif ch == "{":
                c_d += 1
            elif ch == "}":
                if c_d == 0:
                    return found_any
                c_d -= 1
            elif p_d == 0 and b_d == 0 and c_d == 0:
                if ch == ";":
                    return found_any
                if ch == ",":
                    k += 1
                    break
            k += 1
        else:
            return found_any
    return found_any


def _build_initial_symbol_env(
    text: str,
    body_start: int,
    *,
    precomputed_spans: list[tuple[int, int, str, int]] | None = None,
) -> tuple[
    list[dict[str, Any]],
    dict[str, dict[str, str]],
    dict[str, list[str]],
    frozenset[str],
    frozenset[str],
]:
    """Build ISO C++20 namespace-scoped lexical environments visible at `body_start`:
    `(scope_stack, ns_envs, ns_using_directives, member_templates, member_values)`.

    - Namespace aliases (`namespace b = bios;`) are resolved at declaration time and stored inside their own
      enclosing namespace (or local block), never leaking across sibling namespaces or out of closed blocks.
    - Relative qualified names (`unit::pick`) resolve from the innermost enclosing namespace outward, while
      global-rooted names (`::unit::pick`) resolve strictly from global `""`.
    - `using namespace X;` directives are tracked separately from `using X::T;` declarations per `[namespace.udir]`."""
    builtins_env: dict[str, str] = {kw: "type" for kw in _RVALUE_REF_TYPE_KEYWORDS}
    std_env = _build_std_namespace_env()
    ns_envs: dict[str, dict[str, str]] = {"": {}, "std": std_env}
    real_namespaces: set[str] = {"", "std"}
    type_aliases: dict[str, str] = {}
    specialized_templates: dict[str, set[str]] = {}
    partial_spec_templates: set[str] = set()
    sym_names: set[str] = set(std_env.keys())
    sym_owners: dict[str, set[str]] = {k_std: {"std"} for k_std in std_env}
    udir_ver: list[int] = [0]
    lca_cache: dict[Any, list[str]] = {}
    ns_using_by_lca: dict[tuple[str, str], list[str]] = {}
    ns_child_owners: dict[str, set[str]] = {"std": {""}}
    anon_type_seq = 0
    ns_using_directives: dict[str, list[str]] = {}
    ns_using_set: dict[str, set[str]] = {}
    rev_ns_using_env: dict[str, list[str]] = {}
    rev_using_reach_cache: dict[str, set[str]] = {}
    rev_node_to_caches: dict[str, set[str]] = {}
    env_bfs_steps: list[int] = [0]
    member_templates: set[str] = set()
    member_values: set[str] = set()
    outer = _strip_other_func_bodies_prefix(text, body_start, precomputed_spans=precomputed_spans)

    def _add_ns_using(src_ns: str, target_ns: str) -> None:
        existing_set = ns_using_set.setdefault(src_ns, set())
        if target_ns in existing_set:
            return
        existing_set.add(target_ns)
        ns_using_directives.setdefault(src_ns, []).append(target_ns)
        lca_k = _lca_namespace(src_ns, target_ns)
        ns_using_by_lca.setdefault((src_ns, lca_k), []).append(target_ns)
        rev_ns_using_env.setdefault(target_ns, []).append(src_ns)
        udir_ver[0] += 1
        affected = rev_node_to_caches.get(target_ns)
        if affected:
            if env_bfs_steps[0] >= _MAX_USING_BFS_STEPS:
                rev_node_to_caches.clear()
                return
            for owner_ns in list(affected):
                if env_bfs_steps[0] >= _MAX_USING_BFS_STEPS:
                    rev_node_to_caches.clear()
                    return
                reach_s = rev_using_reach_cache.get(owner_ns)
                if reach_s is None or src_ns in reach_s:
                    continue
                reach_s.add(src_ns)
                rev_node_to_caches.setdefault(src_ns, set()).add(owner_ns)
                q_inc = [src_ns]
                qi = 0
                while qi < len(q_inc):
                    env_bfs_steps[0] += 1
                    if env_bfs_steps[0] > _MAX_USING_BFS_STEPS:
                        rev_node_to_caches.clear()
                        return
                    cur_n = q_inc[qi]
                    qi += 1
                    prev_list = rev_ns_using_env.get(cur_n, ())
                    env_bfs_steps[0] += len(prev_list)
                    if env_bfs_steps[0] > _MAX_USING_BFS_STEPS:
                        rev_node_to_caches.clear()
                        return
                    for prev_n in prev_list:
                        if prev_n not in reach_s:
                            reach_s.add(prev_n)
                            rev_node_to_caches.setdefault(prev_n, set()).add(owner_ns)
                            q_inc.append(prev_n)

    # Track open container blocks while scanning `outer` in order:
    # Each entry: (kind: "ns" | "inline_ns" | "type" | "other", qual_name: str, parent_ns: str, extra_prefixes: tuple[str, ...])
    block_stack: list[tuple[str, str, str, tuple[str, ...]]] = []
    # pending_block: (kind, segs: tuple[tuple[bool, str], ...]) where each segment carries its own `is_inline` flag
    pending_block: tuple[str, tuple[tuple[bool, str], ...]] | None = None

    def _current_ns_key() -> str:
        for bkind, bqual, _, _ in reversed(block_stack):
            if bkind in ("ns", "inline_ns", "type"):
                return bqual
        return ""

    def _active_ns_chain() -> tuple[str, ...]:
        chain = [""]
        for bkind, bqual, _, extras in block_stack:
            if bkind in ("ns", "inline_ns", "type"):
                for pref in (*extras, bqual):
                    if pref and pref not in chain:
                        chain.append(pref)
        return tuple(chain)

    def _current_target_envs() -> list[dict[str, str]]:
        # Both anonymous `namespace { ... }` and `inline namespace v1 { ... }` keep their own distinct
        # namespace dict and expose members to `parent_ns` via `ns_using_directives[parent_ns]` per ISO C++20,
        # so they NEVER overwrite direct declarations already present in `parent_ns`!
        return [ns_envs.setdefault(_current_ns_key(), {})]

    def _inside_type_body() -> bool:
        return any(bkind == "type" for bkind, _, _, _ in block_stack)

    def _current_lookup_stack() -> list[dict[str, Any]]:
        root_s = _make_scope(
            builtins_env,
            ns_key=None,
            real_namespaces=real_namespaces,
            type_aliases=type_aliases,
            specialized_templates=specialized_templates,
            partial_spec_templates=partial_spec_templates,
        )
        root_s["_sym_names"] = sym_names
        root_s["_sym_owners"] = sym_owners
        root_s["_udir_ver"] = udir_ver
        root_s["_lca_cache"] = lca_cache
        root_s["_ns_using_by_lca"] = ns_using_by_lca
        root_s["_ns_child_owners"] = ns_child_owners
        root_s["_rev_ns_using"] = rev_ns_using_env
        root_s["_rev_using_reach_cache"] = rev_using_reach_cache
        root_s["_rev_node_to_caches"] = rev_node_to_caches
        root_s["_env_bfs_steps"] = env_bfs_steps
        st = [root_s]
        for pref in _active_ns_chain():
            st.append(_make_scope(ns_envs.setdefault(pref, {}), ns_key=pref))
        return st

    n_out = len(outer)
    stmt_start = True
    idx = 0
    while idx < n_out:
        ch = outer[idx]
        if ch.isspace():
            idx += 1
            continue
        if ch == "{":
            parent_ns = _current_ns_key()
            if pending_block is not None:
                pkind, psegs = pending_block
                pending_block = None
                if not psegs and pkind in ("ns", "inline_ns"):
                    # ISO C++20 [namespace.unnamed]: anonymous `namespace { ... }` gets its own dedicated scope
                    # linked via an implicit `using namespace <anon>;` in `parent_ns` (never overwrites `parent_ns`!).
                    anon_q = f"{parent_ns}::<anon>" if parent_ns else "<anon>"
                    ns_envs.setdefault(anon_q, {})
                    real_namespaces.add(anon_q)
                    if anon_q not in ns_using_directives.get(parent_ns, ()):
                        _add_ns_using(parent_ns, anon_q)
                    block_stack.append(("ns", anon_q, parent_ns, ()))
                elif not psegs and pkind == "type":
                    anon_type_seq += 1
                    anon_t = (
                        f"{parent_ns}::<anon_type#{anon_type_seq}>"
                        if parent_ns
                        else f"<anon_type#{anon_type_seq}>"
                    )
                    ns_envs.setdefault(anon_t, {})
                    block_stack.append(("type", anon_t, parent_ns, ()))
                elif not psegs:
                    block_stack.append(("other", parent_ns, parent_ns, ()))
                elif len(psegs) > _MAX_CONTAINER_DEPTH:
                    block_stack.append(("other", parent_ns, parent_ns, ()))
                else:
                    # Support C++17/C++20 nested namespaces including per-segment `inline` (`namespace api::inline v1 {`)
                    is_ns_block = pkind in ("ns", "inline_ns")
                    acc = parent_ns
                    extras: list[str] = []
                    for seg_inline, seg_name in psegs:
                        prev_acc = acc
                        acc = f"{prev_acc}::{seg_name}" if prev_acc else seg_name
                        ns_envs.setdefault(acc, {})
                        ns_child_owners.setdefault(seg_name.split("<", 1)[0], set()).add(prev_acc)
                        if is_ns_block:
                            real_namespaces.add(acc)
                        if seg_inline and acc not in ns_using_directives.get(prev_acc, ()):
                            _add_ns_using(prev_acc, acc)
                        extras.append(acc)
                    full_q = extras[-1]
                    block_stack.append((pkind, full_q, parent_ns, tuple(extras[:-1])))
            else:
                block_stack.append(("other", parent_ns, parent_ns, ()))
            stmt_start = True
            idx += 1
            continue
        if ch == "}":
            if block_stack:
                block_stack.pop()
            pending_block = None
            stmt_start = True
            idx += 1
            continue
        if ch == ";":
            pending_block = None
            stmt_start = True
            idx += 1
            continue

        if stmt_start:
            stmt_start = False
            k = _skip_leading_decl_attrs(outer, idx)
            if k >= n_out:
                break
            m_w = _IDENT_AT_RE.match(outer, k)
            w = m_w.group(0) if m_w else ""

            # 1. `inline namespace ...`, `namespace b = target;`, or `namespace a::b {`
            is_inline_ns = False
            ns_k = k
            if w == "inline":
                m_inl_ns = _INLINE_NS_AT_RE.match(outer, k)
                if m_inl_ns:
                    is_inline_ns = True
                    ns_k = m_inl_ns.end() - len("namespace")
                    w = "namespace"
            if w == "namespace":
                had_attr_before_ns = k > idx
                in_type_body = _inside_type_body()
                delim, delim_pos = _find_namespace_header_end(outer, ns_k + len("namespace"))
                if delim == "=":
                    parsed_alias = (
                        None
                        if (is_inline_ns or had_attr_before_ns or in_type_body)
                        else _parse_namespace_alias(outer, ns_k)
                    )
                    if parsed_alias is not None:
                        alias_name, is_g, raw_segs, end_after_semi = parsed_alias
                        resolved = _resolve_namespace_path(
                            raw_segs, is_g, _current_lookup_stack(), ns_envs, ns_using_directives, require_namespace=True
                        )
                        if resolved is not None:
                            cur_k_al = _current_ns_key()
                            ns_child_owners.setdefault(alias_name, set()).add(cur_k_al)
                            for t_env in _current_target_envs():
                                t_env[alias_name] = f"ns_alias:{resolved}"
                        idx = end_after_semi
                        stmt_start = True
                        continue
                    # Malformed namespace alias (e.g. `namespace Alias = ::api::;` or `namespace Alias = ::api { ... }` or inside class):
                    # skip cleanly to `;` or skip any attached balanced `{ ... }` body (or abort prefix scan if `{` is unclosed!).
                    stop_delim, stop_pos = _find_namespace_header_end(outer, delim_pos + 1, stop_on_eq=False)
                    if stop_delim == ";":
                        idx = stop_pos + 1
                    elif stop_delim == "{":
                        cl_brace = _skip_balanced_forward(outer, stop_pos, "{", "}")
                        if cl_brace < 0:
                            break
                        idx = cl_brace + 1
                    else:
                        idx = stop_pos
                    stmt_start = True
                    continue
                if delim == "{":
                    header_ok, parsed_segs = (
                        (False, ())
                        if (had_attr_before_ns or in_type_body)
                        else _parse_namespace_header(outer[ns_k + len("namespace") : delim_pos], is_inline_ns)
                    )
                    if header_ok:
                        pending_block = ("inline_ns" if is_inline_ns else "ns", parsed_segs)
                        idx = delim_pos
                        continue
                    # Malformed namespace definition (e.g. `namespace api:: {`, `namespace api::[[attr]] {`, `namespace api::inline asm {`):
                    # skip the balanced `{ ... }` body (or abort prefix scan if `{` is unclosed) so declarations NEVER leak!
                    cl_brace = _skip_balanced_forward(outer, delim_pos, "{", "}")
                    if cl_brace < 0:
                        break
                    idx = cl_brace + 1
                    stmt_start = True
                    continue
                idx = delim_pos + 1 if delim == ";" else delim_pos
                stmt_start = True
                continue

            # 2. `template <...>` declaration
            if w == "template":
                lt = outer.find("<", k + 8)
                if lt >= 0:
                    gt = _skip_template_angle_forward(outer, lt)
                    if gt >= 0:
                        tmp_rec: dict[str, str] = {}
                        tmpl_tag = _record_template_decl(outer, gt, ns_envs[""], only_into=tmp_rec)
                        in_type = _inside_type_body()
                        cur_t_ns = _current_ns_key()
                        for tname, tkind in tmp_rec.items():
                            for t_env in _current_target_envs():
                                t_env[tname] = tkind
                            sym_names.add(tname)
                            sym_owners.setdefault(tname, set()).add(cur_t_ns)
                            if in_type and tkind in ("template_func", "template_type", "template_var"):
                                member_templates.add(tname)
                        if tmpl_tag is not None:
                            t_tag_name, is_t_def, next_t_idx, t_spec_args = tmpl_tag
                            if t_tag_name and t_spec_args is not None:
                                cur_p = _current_ns_key()
                                primary_q = f"{cur_p}::{t_tag_name}" if cur_p else t_tag_name
                                is_partial = bool(outer[lt + 1 : gt].strip())
                                specialized_templates.setdefault(primary_q, set()).add(t_spec_args)
                                if is_partial:
                                    partial_spec_templates.add(primary_q)
                                if is_t_def:
                                    # Only canonical single-builtin explicit specializations (e.g. `template <> struct Types<void>`)
                                    # are indexed under a matchable scope key; partial specs (`Types<T*>`) and non-builtin
                                    # explicit specs (`Types<Item>`, `Types<int*>`) get private unspellable type scopes so
                                    # text matching NEVER collides across scopes or partial patterns!
                                    if not is_partial and _is_canonical_single_builtin_spec(t_spec_args):
                                        spec_seg = f"{t_tag_name}{t_spec_args}"
                                        pending_block = ("type", ((False, spec_seg),))
                                    else:
                                        pending_block = ("type", ())
                            elif is_t_def:
                                pending_block = ("type", ((False, t_tag_name),) if t_tag_name else ())
                            idx = next_t_idx
                            continue
                        idx = gt + 1
                        continue

            # 3. Access specifiers inside `struct`/`class`
            if w in ("public", "private", "protected"):
                colon = outer.find(":", k + len(w))
                if colon >= 0 and outer[k + len(w) : colon].strip() == "":
                    idx = colon + 1
                    stmt_start = True
                    continue

            # 3b. `friend` declarations inside a class (`friend struct Hidden;`, `friend void f();`)
            # never declare member types of the enclosing class (`[class.friend]`).
            if w == "friend":
                f_delim, f_pos = _find_base_clause_end(outer, k + len("friend"))
                if f_delim == ";":
                    idx = f_pos + 1
                elif f_delim == "{":
                    cl_b = _skip_balanced_forward(outer, f_pos, "{", "}")
                    if cl_b < 0:
                        break
                    idx = cl_b + 1
                else:
                    idx = f_pos
                stmt_start = True
                continue

            # 4. `struct`/`class`/`union`/`enum` definition (including `typedef struct ...`, storage/cv prefixes, and unnamed tags)
            parsed_tag = _parse_tag_type_header(outer, k)
            if parsed_tag is not None:
                tag_name, is_tag_def, had_typedef, next_tag_idx, _ = parsed_tag
                scope_name = tag_name
                if tag_name:
                    cur_tag_ns = _current_ns_key()
                    for t_env in _current_target_envs():
                        t_env.setdefault(tag_name, "type")
                    sym_names.add(tag_name)
                    sym_owners.setdefault(tag_name, set()).add(cur_tag_ns)
                if is_tag_def:
                    typedef_alias_names: list[str] = []
                    if had_typedef:
                        cl_b = _skip_balanced_forward(outer, next_tag_idx, "{", "}")
                        if cl_b >= 0:
                            semi = outer.find(";", cl_b + 1)
                            if semi > cl_b + 1:
                                cur_td_ns = _current_ns_key()
                                for raw_td in _split_top_level_commas(outer[cl_b + 1 : semi]):
                                    td_name = raw_td.strip()
                                    if _IDENT_AT_RE.fullmatch(td_name) and td_name not in _ISO_CPP20_KEYWORDS:
                                        for t_env in _current_target_envs():
                                            t_env.setdefault(td_name, "type")
                                        sym_names.add(td_name)
                                        sym_owners.setdefault(td_name, set()).add(cur_td_ns)
                                        typedef_alias_names.append(td_name)
                                        if scope_name is None:
                                            scope_name = td_name
                    if scope_name and typedef_alias_names:
                        cur_p = _current_ns_key()
                        target_q = f"{cur_p}::{scope_name}" if cur_p else scope_name
                        for td_name in typedef_alias_names:
                            alias_q = f"{cur_p}::{td_name}" if cur_p else td_name
                            if alias_q != target_q:
                                type_aliases[alias_q] = target_q
                                ns_child_owners.setdefault(td_name, set()).add(cur_p)
                    pending_block = ("type", ((False, scope_name),) if scope_name else ())
                idx = next_tag_idx
                continue

            # 5. `using`, `typedef`, or variable/function declaration in current namespace/type scope
            if w or outer[k : k + 2] == "::":
                probe_scope = _make_scope({}, ns_key=None)
                lookup_now = _current_lookup_stack()
                if _try_parse_local_decl(outer, idx, [*lookup_now, probe_scope], ns_envs, ns_using_directives):
                    cur_ns_k = _current_ns_key()
                    in_type = _inside_type_body()
                    if not in_type:
                        for target_ns, _ in probe_scope["using_ns"]:
                            _add_ns_using(cur_ns_k, target_ns)
                    for al_name, al_target in probe_scope["local_type_aliases"].items():
                        al_q = f"{cur_ns_k}::{al_name}" if cur_ns_k else al_name
                        if al_q != al_target:
                            type_aliases[al_q] = al_target
                            ns_child_owners.setdefault(al_name, set()).add(cur_ns_k)
                    for vname, vkind in probe_scope["symbols"].items():
                        for t_env in _current_target_envs():
                            if w == "using" or w == "typedef" or vname not in t_env or t_env.get(vname) == "value":
                                t_env[vname] = vkind
                        if vkind.startswith("ns_alias:"):
                            ns_child_owners.setdefault(vname, set()).add(cur_ns_k)
                        else:
                            sym_names.add(vname)
                            sym_owners.setdefault(vname, set()).add(cur_ns_k)
                        if in_type and vkind == "value":
                            member_values.add(vname)
        idx += 1

    # Build active lexical scope stack visible inside this function (`[builtins, "", ...enclosing_ns..., func_scope]`)
    active_chain = _active_ns_chain()
    func_symbols: dict[str, str] = {}
    extra_qual_envs: list[str] = []

    hdr_end = _find_func_param_close_paren(text, body_start - 1)
    if hdr_end >= 0 and text[hdr_end] == ")":
        open_p = _skip_balanced_backward(text, hdr_end, "(", ")")
        if open_p >= 0:
            # If out-of-line qualified definition `void ns::Cls::f(...)`, include `ns` and `ns::Cls` in scope!
            fn_word, fn_before = _read_word_backward(text, open_p - 1)
            if fn_word:
                is_q, _, q_segs, _ = _read_qualified_prefix_backward(text, fn_before)
                if is_q and q_segs:
                    acc_q: list[str] = []
                    for seg in q_segs:
                        acc_q.append(seg)
                        cand = "::".join(acc_q)
                        if cand in ns_envs and cand not in active_chain:
                            extra_qual_envs.append(cand)
            # Check for `template <...>` immediately preceding this function header
            stmt_boundary = max(text.rfind(";", 0, open_p), text.rfind("}", 0, open_p), text.rfind("{", 0, open_p))
            hdr_prefix = text[stmt_boundary + 1 : open_p]
            m_ft = _TEMPLATE_KW_RE.search(hdr_prefix)
            if m_ft:
                gt = _skip_template_angle_forward(hdr_prefix, m_ft.end() - 1)
                if gt >= 0:
                    tparams = hdr_prefix[m_ft.end() : gt]
                    for tp in _split_top_level_commas(tparams, is_param_list=True):
                        m_tp = _TEMPLATE_TYPE_PARAM_RE.search(tp)
                        if m_tp:
                            func_symbols[m_tp.group(1)] = "type"
                        else:
                            nt_name = _extract_param_name(tp)
                            if nt_name:
                                func_symbols[nt_name] = "value"
            params_txt = text[open_p + 1 : hdr_end]
            for raw_param in _split_top_level_commas(params_txt, is_param_list=True):
                pname = _extract_param_name(raw_param)
                if pname:
                    func_symbols[pname] = "value"

    root_final = _make_scope(
        builtins_env,
        ns_key=None,
        real_namespaces=real_namespaces,
        type_aliases=type_aliases,
        specialized_templates=specialized_templates,
        partial_spec_templates=partial_spec_templates,
    )
    root_final["_sym_names"] = sym_names
    root_final["_sym_owners"] = sym_owners
    root_final["_udir_ver"] = udir_ver
    root_final["_lca_cache"] = lca_cache
    root_final["_ns_using_by_lca"] = ns_using_by_lca
    root_final["_ns_child_owners"] = ns_child_owners
    root_final["_rev_ns_using"] = rev_ns_using_env
    root_final["_rev_using_reach_cache"] = rev_using_reach_cache
    root_final["_rev_node_to_caches"] = rev_node_to_caches
    root_final["_env_bfs_steps"] = env_bfs_steps
    scope_stack: list[dict[str, Any]] = [root_final]
    for pref in (*active_chain, *extra_qual_envs):
        scope_stack.append(_make_scope(ns_envs.setdefault(pref, {}), ns_key=pref))
    scope_stack.append(_make_scope(func_symbols, ns_key=None))
    return scope_stack, ns_envs, ns_using_directives, frozenset(member_templates), frozenset(member_values)


def _is_rvalue_ref_at(
    text: str,
    op_idx: int,
    scope_stack: list[dict[str, Any]],
    ns_envs: dict[str, dict[str, str]],
    ns_using_directives: dict[str, list[str]],
) -> bool:
    """Return True if `&&` at `op_idx` is a C++ rvalue-reference declarator (`T&& x{...}`, `other::T&&`,
    `auto&&`, `decltype(x)&&`, `std::pair<int,int>&& p(...)`, `Box<int,int>&& p(...)`) rather than logical AND."""
    k = op_idx - 1
    while k >= 0 and text[k].isspace():
        k -= 1
    if k < 0:
        return False
    ch = text[k]
    if ch == "*":
        return True
    if ch.isalnum() or ch == "_":
        word, before = _read_word_backward(text, k)
        _, sym = _lookup_qualified_symbol(text, word, before, scope_stack, ns_envs, ns_using_directives)
        return sym == "type"
    if ch == ")":
        open_p = _skip_balanced_backward(text, k, "(", ")")
        if open_p >= 0:
            prev_word, _ = _read_word_backward(text, open_p - 1)
            return prev_word == "decltype"
        return False
    if ch == ">" and not (k > 0 and text[k - 1] == "-"):
        open_a = _skip_balanced_backward(text, k, "<", ">")
        if open_a < 0 or any(c in ";{}" for c in text[open_a + 1 : k]):
            return False
        tmpl_word, before_tmpl = _read_word_backward(text, open_a - 1)
        if not tmpl_word:
            return False
        _, sym = _lookup_qualified_symbol(text, tmpl_word, before_tmpl, scope_stack, ns_envs, ns_using_directives)
        return sym == "template_type"
    return False


def _match_template_arg_list_end(
    full_text: str,
    lt_pos: int,
    scope_stack: list[dict[str, Any]],
    ns_envs: dict[str, dict[str, str]],
    ns_using_directives: dict[str, list[str]],
    member_templates: frozenset[str],
    member_values: frozenset[str],
) -> int | None:
    """If `<` at `lt_pos` opens a balanced C++ template argument list `<...>`, return index right past `>`.
    Uses ISO C++20 scoped aliases, relative-first qualified lookup, and LCA `using namespace` resolution."""
    n = len(full_text)
    if lt_pos + 1 >= n or full_text[lt_pos + 1] in ("<", "=") or (lt_pos > 0 and full_text[lt_pos - 1] == "<"):
        return None
    prev_word, before_word = _read_word_backward(full_text, lt_pos - 1)
    if not prev_word or prev_word[0].isdigit() or prev_word in _TEMPLATE_NON_ID_KEYWORDS:
        return None

    # Check lexical symbol kind of `prev_word` (respecting member access `.` / `->` and namespace qualification `ns::`)
    b = before_word
    while b >= 0 and full_text[b].isspace():
        b -= 1
    is_member = (b >= 0 and full_text[b] == ".") or (b >= 1 and full_text[b - 1 : b + 1] == "->")
    is_known_tmpl = False
    if is_member:
        if prev_word in member_values and prev_word not in member_templates:
            return None
        is_known_tmpl = prev_word in member_templates
    else:
        _, sym = _lookup_qualified_symbol(
            full_text, prev_word, before_word, scope_stack, ns_envs, ns_using_directives
        )
        if sym in ("value", "type"):
            return None
        is_known_tmpl = sym in ("template_type", "template_func", "template_var")

    # For undeclared external identifiers (header-less snippets like `pick<1, 2>(...)`), require tight `<`
    # adjacency so comparison spacing (`a < b, c > (...)`) is rejected even if `a` was undeclared.
    if not is_known_tmpl and full_text[lt_pos - 1].isspace():
        return None

    angle = 1
    p_depth = 0
    b_depth = 0
    c_depth = 0
    saw_top_logical = False
    j = lt_pos + 1
    while j < n:
        ch = full_text[j]
        if ch == ";":
            return None
        if ch == "(":
            p_depth += 1
        elif ch == ")":
            if p_depth == 0:
                return None
            p_depth -= 1
        elif ch == "[":
            b_depth += 1
        elif ch == "]":
            if b_depth == 0:
                return None
            b_depth -= 1
        elif ch == "{":
            c_depth += 1
        elif ch == "}":
            if c_depth == 0:
                return None
            c_depth -= 1
        elif p_depth == 0 and b_depth == 0 and c_depth == 0:
            nxt = full_text[j + 1] if j + 1 < n else ""
            if ch in ("<", ">", "=", "!") and nxt == "=":
                j += 2
                continue
            if ch == "-" and nxt == ">":
                j += 2
                continue
            if ch == "<" and nxt == "<":
                j += 2
                continue
            if (ch == "&" and nxt == "&") or (ch == "|" and nxt == "|"):
                saw_top_logical = True
                j += 2
                continue
            if ch == "<":
                angle += 1
            elif ch == ">":
                angle -= 1
                if angle == 0:
                    end_gt = j
                    k = end_gt + 1
                    while k < n and full_text[k].isspace():
                        k += 1
                    if k >= n:
                        return None
                    nc = full_text[k]
                    n2 = full_text[k : k + 2]
                    if not is_known_tmpl and nc == "(" and k > end_gt + 1:
                        return None
                    if nc in ("(", "{"):
                        return end_gt + 1
                    if n2 == "::" and (not saw_top_logical or "," in full_text[lt_pos + 1 : end_gt]):
                        return end_gt + 1
                    if nc in (")", "]", ",", ";", "?", ":") or n2 in ("&&", "||", "==", "!="):
                        return end_gt + 1
                    return None
        j += 1
    return None


def _requires_expr_start_before_brace(text: str, brace_idx: int) -> int | None:
    """If `{` at `brace_idx` opens a C++20 `requires [params] { ... }` expression, return index of `requires`."""
    k = brace_idx - 1
    while k >= 0 and text[k].isspace():
        k -= 1
    if k < 0:
        return None
    if text[k] == ")":
        open_p = _skip_balanced_backward(text, k, "(", ")")
        if open_p < 0:
            return None
        k = open_p - 1
        while k >= 0 and text[k].isspace():
            k -= 1
        if k < 0:
            return None
    word, before = _read_word_backward(text, k)
    if word == "requires":
        return before + 1
    return None


def _is_requires_expr_brace(text: str, brace_idx: int) -> bool:
    """Return True if `{` at `brace_idx` opens a C++20 `requires [params] { ... }` body."""
    return _requires_expr_start_before_brace(text, brace_idx) is not None


def _find_lambda_intro_start(text: str, brace_idx: int) -> int:
    """Return index of the opening `[` of a C++11/17/20 lambda introducer if `{` at `brace_idx` opens a lambda body
    (including C++20 generic `[]<...>` and `requires` clauses/expressions), or `-1` otherwise."""
    j = brace_idx - 1
    need_requires_kw = False
    while j >= 0:
        while j >= 0 and text[j].isspace():
            j -= 1
        if j < 0:
            return -1
        ch = text[j]
        if ch == ")":
            open_p = _skip_balanced_backward(text, j, "(", ")")
            if open_p < 0:
                return -1
            j = open_p - 1
            continue
        if ch == "}":
            # Allow skipping a C++20 `requires [params] { ... }` expression inside a lambda's `requires`-clause!
            open_c = _skip_balanced_backward(text, j, "{", "}")
            if open_c < 0:
                return -1
            req_start = _requires_expr_start_before_brace(text, open_c)
            if req_start is None:
                return -1
            need_requires_kw = True
            j = req_start - 1
            continue
        if ch == ">":
            if j > 0 and text[j - 1] == "-":
                j -= 2
                continue
            open_a = _skip_balanced_backward(text, j, "<", ">")
            if open_a < 0 or any(c in ";{}" for c in text[open_a + 1 : j]):
                return -1
            j = open_a - 1
            continue
        if ch == "]":
            # Skip C++ attributes like `[[nodiscard]]` / `[ [likely] ]` instead of confusing them with capture lists!
            prev_r = j - 1
            while prev_r >= 0 and text[prev_r].isspace():
                prev_r -= 1
            if prev_r >= 0 and text[prev_r] == "]":
                inner_open = _skip_balanced_backward(text, prev_r, "[", "]")
                if inner_open > 0:
                    prev_l = inner_open - 1
                    while prev_l >= 0 and text[prev_l].isspace():
                        prev_l -= 1
                    if prev_l >= 0 and text[prev_l] == "[":
                        j = prev_l - 1
                        continue
            if need_requires_kw:
                return -1
            open_b = _skip_balanced_backward(text, j, "[", "]")
            if open_b < 0:
                return -1
            k = open_b - 1
            while k >= 0 and text[k].isspace():
                k -= 1
            if k < 0:
                return open_b
            prev = text[k]
            if prev in ("[", "]"):
                return -1
            if prev.isalnum() or prev == "_":
                word, _ = _read_word_backward(text, k)
                return open_b if word in _LAMBDA_INTRO_PREV_KEYWORDS else -1
            return open_b
        if ch in (";", "{", ",", "?", "."):
            return -1
        if ch == "=":
            if j > 0 and text[j - 1] in ("=", "!"):
                need_requires_kw = True
                j -= 2
                continue
            return -1
        if ch == "!":
            need_requires_kw = True
            j -= 1
            continue
        if ch == "|":
            if j > 0 and text[j - 1] == "|":
                need_requires_kw = True
                j -= 2
                continue
            return -1
        if ch == ":":
            if j > 0 and text[j - 1] == ":":
                j -= 2
                continue
            return -1
        if ch in ("*", "&"):
            j -= 1
            continue
        if ch.isalnum() or ch == "_":
            word, before = _read_word_backward(text, j)
            if word == "requires":
                need_requires_kw = False
            j = before
            continue
        return -1
    return -1


def _is_lambda_body_brace(text: str, brace_idx: int) -> bool:
    """Return True if `{` at `brace_idx` opens a C++11/17/20 lambda body (`[captures]... {`),
    including C++20 `requires` clauses and `requires { ... }` expressions."""
    return _find_lambda_intro_start(text, brace_idx) >= 0


def _is_local_type_brace(text: str, brace_idx: int) -> bool:
    """Return True if `{` at `brace_idx` opens a local `struct`/`class`/`union` definition inside a function
    (supporting C++11/17/20 attributes like `[[maybe_unused]]` and `alignas(...)`)."""
    j = brace_idx - 1
    saw_base_colon = False
    header_words: list[str] = []
    while j >= 0:
        while j >= 0 and text[j].isspace():
            j -= 1
        if j < 0:
            return False
        ch = text[j]
        if ch in (";", "{", "}", "=", "("):
            return False
        if ch == ")":
            open_p = _skip_balanced_backward(text, j, "(", ")")
            if open_p < 0:
                return False
            prev_word, before = _read_word_backward(text, open_p - 1)
            if prev_word in ("alignas", "__attribute__"):
                j = before
                continue
            return False
        if ch == "]":
            if j > 0 and text[j - 1] == "]":
                inner_open = _skip_balanced_backward(text, j - 1, "[", "]")
                if inner_open > 0 and text[inner_open - 1] == "[":
                    j = inner_open - 2
                    continue
            return False
        if ch == ">":
            open_a = _skip_balanced_backward(text, j, "<", ">")
            if open_a < 0 or any(c in ";{}" for c in text[open_a + 1 : j]):
                return False
            j = open_a - 1
            continue
        if ch == ":":
            if j > 0 and text[j - 1] == ":":
                j -= 2
                continue
            saw_base_colon = True
            header_words.clear()
            j -= 1
            continue
        if ch == ",":
            if not saw_base_colon:
                # Base-list commas only appear to the right of `:` (so we have not reached `:` yet walking backward)
                j -= 1
                continue
            return False
        if ch.isalnum() or ch == "_":
            word, before = _read_word_backward(text, j)
            if word in _LOCAL_TYPE_KEYWORDS:
                non_final = [w for w in header_words if w != "final"]
                return len(non_final) <= 1
            header_words.append(word)
            j = before
            continue
        return False
    return False


def _apply_short_circuit_token(
    stack: list[tuple[str, int, int, int, int]],
    token: str,
    depth: int,
    paren: int,
    bracket: int,
    angle: int = 0,
) -> None:
    """Update a C++17/20 precedence-aware short-circuit stack `(kind, depth, paren, bracket, angle)` in place.

    ISO C++17 precedence & grammar:
    - `&&` (L14) > `||` (L15) > `?:` / `=` (L16) > `,` (L17).
    - Between `?` and `:` lies a full `expression` (unparenthesized `,` does NOT end `ternary_true`).
    - After `:`, the false branch is `assignment-expression`, so `,` at the same `(depth, paren, bracket, angle)`
      terminates `&&`, `||`, and `ternary_false` (restoring unconditional evaluation on the comma RHS).
    """
    pos = (depth, paren, bracket, angle)
    if token == "&&":
        stack.append(("&&", depth, paren, bracket, angle))
    elif token == "||":
        while stack and stack[-1] == ("&&", depth, paren, bracket, angle):
            stack.pop()
        stack.append(("||", depth, paren, bracket, angle))
    elif token == "?":
        while stack and stack[-1][1:] == pos and stack[-1][0] in ("&&", "||"):
            stack.pop()
        stack.append(("ternary_true", depth, paren, bracket, angle))
    elif token == ":":
        idx = len(stack) - 1
        while idx >= 0 and stack[idx][1:] == pos and stack[idx][0] in ("&&", "||", "ternary_false"):
            idx -= 1
        if idx >= 0 and stack[idx] == ("ternary_true", depth, paren, bracket, angle):
            del stack[idx + 1 :]
            stack[idx] = ("ternary_false", depth, paren, bracket, angle)
    elif token == ",":
        while stack and stack[-1][1:] == pos and stack[-1][0] in ("&&", "||", "ternary_false"):
            stack.pop()
    elif token == "=":
        # Built-in logical `&&` has higher precedence than `=` and yields a prvalue; a top-level `=` at the
        # exact same `(depth, paren, bracket, angle)` means `&&` was a C++ rvalue-reference declarator (`T&& x = ...`).
        while stack and stack[-1] == ("&&", depth, paren, bracket, angle):
            stack.pop()


def _classify_cond_prefix_short_circuited(
    full_text: str,
    cond_abs_start: int,
    target_offsets: list[int],
    scope_stack: list[dict[str, Any]],
    ns_envs: dict[str, dict[str, str]],
    ns_using_directives: dict[str, list[str]],
    member_templates: frozenset[str],
    member_values: frozenset[str],
    *,
    is_for: bool = False,
) -> dict[int, bool]:
    """Batch-evaluate in ONE single forward pass whether each offset in `target_offsets` inside `if`/`while`/`for`
    `(...)` is short-circuited (or inside a deferred lambda/`requires`/local type body or `for` increment clause)."""
    if not target_offsets:
        return {}
    sorted_targets = sorted(set(target_offsets))
    max_end = sorted_targets[-1]
    cond_prefix = full_text[cond_abs_start:max_end]
    cond_scopes: list[dict[str, Any]] = [*scope_stack, _make_scope({}, ns_key=None)]
    stack: list[tuple[str, int, int, int, int]] = []
    depth = 0
    paren = 0
    bracket = 0
    angle = 0
    nested_callable_depths: list[int] = []
    top_semis = 0
    at_stmt_start = True
    n = len(cond_prefix)
    results: dict[int, bool] = {}
    t_idx = 0
    n_targets = len(sorted_targets)
    next_rel = sorted_targets[0] - cond_abs_start

    def _cond_now() -> bool:
        return bool(nested_callable_depths or stack or (is_for and top_semis >= 2))

    i = 0
    while i < n:
        while t_idx < n_targets and i >= next_rel:
            results[sorted_targets[t_idx]] = _cond_now()
            t_idx += 1
            if t_idx < n_targets:
                next_rel = sorted_targets[t_idx] - cond_abs_start
        if t_idx >= n_targets:
            break
        ch = cond_prefix[i]
        if ch.isspace():
            i += 1
            continue
        if at_stmt_start and depth == 0 and paren == 0 and bracket == 0 and angle == 0:
            if ch.isalpha() or ch == "_" or ch == "[" or cond_prefix[i : i + 2] == "::":
                _try_parse_local_decl(full_text, cond_abs_start + i, cond_scopes, ns_envs, ns_using_directives)
            at_stmt_start = False
        if ch == "(":
            paren += 1
            i += 1
            continue
        if ch == ")":
            stack = [e for e in stack if not (e[1] == depth and e[2] >= paren)]
            paren = max(0, paren - 1)
            i += 1
            continue
        if ch == "[":
            bracket += 1
            i += 1
            continue
        if ch == "]":
            stack = [e for e in stack if not (e[1] == depth and e[3] >= bracket)]
            bracket = max(0, bracket - 1)
            i += 1
            continue
        if ch == "<":
            tmpl_end = _match_template_arg_list_end(
                full_text,
                cond_abs_start + i,
                cond_scopes,
                ns_envs,
                ns_using_directives,
                member_templates,
                member_values,
            )
            if tmpl_end is not None:
                rel_end = tmpl_end - cond_abs_start
                if rel_end <= next_rel:
                    i = rel_end
                    continue
                if rel_end <= n:
                    while t_idx < n_targets and next_rel < rel_end:
                        results[sorted_targets[t_idx]] = _cond_now()
                        t_idx += 1
                        if t_idx < n_targets:
                            next_rel = sorted_targets[t_idx] - cond_abs_start
                    i = rel_end
                    continue
                angle += 1
                i += 1
                continue
        if ch == "{":
            abs_i = cond_abs_start + i
            depth += 1
            cond_scopes.append(_make_scope({}, ns_key=None))
            if (
                _is_lambda_body_brace(full_text, abs_i)
                or _is_local_type_brace(full_text, abs_i)
                or _is_requires_expr_brace(full_text, abs_i)
            ):
                nested_callable_depths.append(depth)
            i += 1
            continue
        if ch == "}":
            if nested_callable_depths and nested_callable_depths[-1] == depth:
                nested_callable_depths.pop()
            if len(cond_scopes) > len(scope_stack) + 1:
                cond_scopes.pop()
            stack = [e for e in stack if e[1] < depth]
            depth = max(0, depth - 1)
            i += 1
            continue
        if ch == ";":
            if depth == 0 and paren == 0 and bracket == 0 and angle == 0:
                top_semis += 1
                stack.clear()
                at_stmt_start = True
            else:
                stack = [e for e in stack if not (e[1] == depth and e[2] >= paren)]
            i += 1
            continue
        if ch == ":" and i + 1 < n and cond_prefix[i + 1] == ":":
            i += 2
            continue
        if ch in ("=", "!", "<", ">") and i + 1 < n and cond_prefix[i + 1] == "=":
            i += 2
            continue
        if ch == "&" and i + 1 < n and cond_prefix[i + 1] == "&":
            if not _is_rvalue_ref_at(full_text, cond_abs_start + i, cond_scopes, ns_envs, ns_using_directives):
                _apply_short_circuit_token(stack, "&&", depth, paren, bracket, angle)
            i += 2
            continue
        if ch == "|" and i + 1 < n and cond_prefix[i + 1] == "|":
            _apply_short_circuit_token(stack, "||", depth, paren, bracket, angle)
            i += 2
            continue
        if ch in ("a", "o"):
            alt_op = _ALT_SC_KW_RE.match(cond_prefix, i)
            if alt_op:
                _apply_short_circuit_token(stack, _ALT_SC_OPERATORS[alt_op.group(0)], depth, paren, bracket, angle)
                i = alt_op.end()
                continue
        if ch in ("?", ":", ",", "="):
            _apply_short_circuit_token(stack, ch, depth, paren, bracket, angle)
            i += 1
            continue
        i += 1
    final_cond = _cond_now()
    while t_idx < n_targets:
        results[sorted_targets[t_idx]] = final_cond
        t_idx += 1
    return results


def _new_scope_frame(*, is_nested: bool = False) -> dict[str, Any]:
    return {
        "is_nested": is_nested,
        "depth": 0,
        "stmt_paren": 0,
        "stmt_bracket": 0,
        "stmt_angle": 0,
        "cond_depths": [],
        "dead_depths": set(),
        "dead_cond_depths": set(),
        "try_depths": set(),
        "may_skip_depths": set(),
        "may_skip_until_labels": set(),
        "seen_labels": set(),
        "pending_else_dead_at_depth": {},
        "all_prev_arms_false_at_depth": {},
        "loop_stack": [],
        "short_circuit_stack": [],
        "pending_cond": False,
        "pending_dead_cond": False,
        "pending_try": False,
        "pending_do": False,
        "pending_loop_kind": None,
        "just_closed_do": None,
        "skipped_until_label": None,
        "pending_return": None,
        "at_stmt_start": True,
    }


_CPP_EXCEPTION_KW_RE = re.compile(r"\b(?:try|catch|throw)\b")
_SC_FALSE_LITS = frozenset({"false", "0", "nullptr", "NULL"})
_SC_TRUE_LITS = frozenset({"true", "1"})


def _lhs_is_const_literal(
    txt: str, end_excl: int, target_set: frozenset[str], *, op: str = "&&", floor: int = 0
) -> bool:
    """Check for a standalone literal operand within the current expression."""
    k = end_excl - 1
    while k >= floor and txt[k].isspace():
        k -= 1
    open_count = 0
    while k >= floor and txt[k] == ")":
        open_count += 1
        k -= 1
        while k >= floor and txt[k].isspace():
            k -= 1
    if k < floor:
        return False
    w, prev_k = _read_word_backward(txt, k)
    if w not in target_set:
        return False
    k = prev_k
    while open_count > 0:
        while k >= floor and txt[k].isspace():
            k -= 1
        if k < floor or txt[k] != "(":
            return False
        open_count -= 1
        k -= 1
    while k >= floor and txt[k].isspace():
        k -= 1
    if k < floor:
        return True
    ch_b = txt[k]
    if ch_b in ("(", "[", "{", "}", ";", ",", "?", ":"):
        return True
    if ch_b == "&" and k > floor and txt[k - 1] == "&":
        # && binds more tightly than ||, so flag && true is the LHS of ||.
        return op == "&&"
    if ch_b == "|" and k > floor and txt[k - 1] == "|":
        return True
    if ch_b == "=" and (k == floor or txt[k - 1] not in ("=", "!", "<", ">", "+", "-", "*", "/", "%", "&", "|", "^")):
        return True
    wb, _ = _read_word_backward(txt, k)
    if wb == "and":
        return op == "&&"
    return wb in ("or", "return", "else", "do")


def _is_try_or_catch_block_header(txt: str, open_brace: int, paren_open_by_close: dict[int, int]) -> bool:
    """Identify an exception block using the function's matched header delimiters."""
    keyword, previous = _read_word_backward(txt, open_brace - 1)
    if keyword == "try":
        return True
    header_open = paren_open_by_close.get(previous)
    if keyword or header_open is None:
        return False
    keyword, _ = _read_word_backward(txt, header_open - 1)
    return keyword == "catch"


_COND_FAST_SKIP_RE = re.compile(
    r"&&|\|\||\?|\b(?:if|else|switch|case|default|while|for|do|try|catch|return|goto|throw|break|continue|co_return|co_await|co_yield|and|or)\b"
)


def _classify_offsets_in_conditional(
    text: str,
    body_start: int,
    target_offsets: list[int],
    *,
    precomputed_spans: list[tuple[int, int, str, int]] | None = None,
    env_cache: dict[int, Any] | None = None,
    env_body_start: int | None = None,
) -> dict[int, bool]:
    """Single-pass O(body_len) classifier returning `{off: is_conditional}` for all `target_offsets` inside one function body.

    Avoids O(K * L) prefix re-scanning when a single function contains hundreds of ADC2/Wi-Fi/helper events."""
    if not target_offsets:
        return {}
    sorted_targets = sorted(set(target_offsets))
    base_offset = body_start + 1
    max_target = sorted_targets[-1]
    slice_txt = text[base_offset:max_target]
    if "{" not in slice_txt and not _COND_FAST_SKIP_RE.search(slice_txt):
        return {off: False for off in sorted_targets}
    env_key = body_start if env_body_start is None else env_body_start
    cached_env = env_cache.get(env_key) if env_cache is not None else None
    if cached_env is not None:
        base_stack, ns_envs, ns_using_directives, member_templates, member_values = cached_env
        top_fn = base_stack[-1]
        fresh_fn = _make_scope(dict(top_fn["symbols"]), ns_key=None, using_ns=list(top_fn["using_ns"]))
        fresh_fn["local_type_aliases"] = dict(top_fn["local_type_aliases"])
        scope_stack = [*base_stack[:-1], fresh_fn]
    else:
        built_env = _build_initial_symbol_env(text, env_key, precomputed_spans=precomputed_spans)
        if env_cache is not None:
            env_cache[env_key] = built_env
            base_stack, ns_envs, ns_using_directives, member_templates, member_values = built_env
            top_fn = base_stack[-1]
            fresh_fn = _make_scope(dict(top_fn["symbols"]), ns_key=None, using_ns=list(top_fn["using_ns"]))
            fresh_fn["local_type_aliases"] = dict(top_fn["local_type_aliases"])
            scope_stack = [*base_stack[:-1], fresh_fn]
        else:
            scope_stack, ns_envs, ns_using_directives, member_templates, member_values = built_env
    base_scope_len = len(scope_stack)
    frame_stack: list[dict[str, Any]] = [_new_scope_frame(is_nested=False)]
    n = len(slice_txt)
    results: dict[int, bool] = {}
    t_idx = 0
    n_targets = len(sorted_targets)
    next_rel = sorted_targets[0] - base_offset

    def _is_cond_now() -> bool:
        if len(frame_stack) > 1:
            return True
        root = frame_stack[0]
        return bool(
            root["cond_depths"]
            or root["dead_depths"]
            or root["try_depths"]
            or root["may_skip_depths"]
            or root["may_skip_until_labels"]
            or root["pending_cond"]
            or root["skipped_until_label"] is not None
            or root["short_circuit_stack"]
        )

    i = 0
    while i < n:
        while t_idx < n_targets and i >= next_rel:
            results[sorted_targets[t_idx]] = _is_cond_now()
            t_idx += 1
            if t_idx < n_targets:
                next_rel = sorted_targets[t_idx] - base_offset
        if t_idx >= n_targets:
            break
        f = frame_stack[-1]
        ch = slice_txt[i]
        if ch.isspace():
            i += 1
            continue
        was_stmt_start = bool(f["at_stmt_start"])
        if (
            f["at_stmt_start"]
            and f["stmt_paren"] == 0
            and f["stmt_bracket"] == 0
            and f["stmt_angle"] == 0
            and not f["pending_cond"]
            and not f["pending_do"]
        ):
            if ch.isalpha() or ch == "_" or ch == "[" or slice_txt[i : i + 2] == "::":
                _try_parse_local_decl(text, base_offset + i, scope_stack, ns_envs, ns_using_directives)
            f["at_stmt_start"] = False
        if ch == "(":
            f["stmt_paren"] += 1
            i += 1
            continue
        if ch == ")":
            d_cur, p_cur = f["depth"], f["stmt_paren"]
            f["short_circuit_stack"] = [e for e in f["short_circuit_stack"] if not (e[1] == d_cur and e[2] >= p_cur)]
            f["stmt_paren"] = max(0, p_cur - 1)
            i += 1
            continue
        if ch == "[":
            f["stmt_bracket"] += 1
            i += 1
            continue
        if ch == "]":
            d_cur, b_cur = f["depth"], f["stmt_bracket"]
            f["short_circuit_stack"] = [e for e in f["short_circuit_stack"] if not (e[1] == d_cur and e[3] >= b_cur)]
            f["stmt_bracket"] = max(0, b_cur - 1)
            i += 1
            continue
        if ch == "<":
            tmpl_end = _match_template_arg_list_end(
                text,
                base_offset + i,
                scope_stack,
                ns_envs,
                ns_using_directives,
                member_templates,
                member_values,
            )
            if tmpl_end is not None:
                rel_end = tmpl_end - base_offset
                if rel_end <= next_rel:
                    i = rel_end
                    continue
                if rel_end <= n:
                    while t_idx < n_targets and next_rel < rel_end:
                        results[sorted_targets[t_idx]] = _is_cond_now()
                        t_idx += 1
                        if t_idx < n_targets:
                            next_rel = sorted_targets[t_idx] - base_offset
                    i = rel_end
                    continue
                f["stmt_angle"] += 1
                i += 1
                continue
        if ch == ":" and i + 1 < n and slice_txt[i + 1] == ":":
            i += 2
            continue
        if ch in ("=", "!", "<", ">") and i + 1 < n and slice_txt[i + 1] == "=":
            i += 2
            continue
        if ch == "&" and i + 1 < n and slice_txt[i + 1] == "&":
            if (
                not f["dead_depths"]
                and f["skipped_until_label"] is None
                and not _is_rvalue_ref_at(text, base_offset + i, scope_stack, ns_envs, ns_using_directives)
            ):
                _apply_short_circuit_token(
                    f["short_circuit_stack"], "&&", f["depth"], f["stmt_paren"], f["stmt_bracket"], f["stmt_angle"]
                )
            i += 2
            continue
        if ch == "|" and i + 1 < n and slice_txt[i + 1] == "|":
            if not f["dead_depths"] and f["skipped_until_label"] is None:
                _apply_short_circuit_token(
                    f["short_circuit_stack"], "||", f["depth"], f["stmt_paren"], f["stmt_bracket"], f["stmt_angle"]
                )
            i += 2
            continue
        if ch in ("?", ":", ",", "="):
            if not f["dead_depths"] and f["skipped_until_label"] is None:
                _apply_short_circuit_token(
                    f["short_circuit_stack"], ch, f["depth"], f["stmt_paren"], f["stmt_bracket"], f["stmt_angle"]
                )
            i += 1
            continue
        if ch == "{":
            # Isolate C++ lambdas, C++20 `requires { ... }` expressions, and local `struct`/`class`/`union` bodies
            # in their own frame so inner `return`/`break`/`continue`/`goto`/`;` NEVER leak into the enclosing function!
            abs_i = base_offset + i
            scope_stack.append(_make_scope({}, ns_key=None))
            if (
                _is_lambda_body_brace(text, abs_i)
                or _is_local_type_brace(text, abs_i)
                or _is_requires_expr_brace(text, abs_i)
            ):
                frame_stack.append(_new_scope_frame(is_nested=True))
                i += 1
                continue
            f["depth"] += 1
            f["just_closed_do"] = None
            f["at_stmt_start"] = True
            if f["pending_do"]:
                f["loop_stack"].append({"kind": "do", "depth": f["depth"], "had_break": False, "had_continue": False})
                f["pending_do"] = False
            elif f["pending_try"]:
                f["try_depths"].add(f["depth"])
                f["pending_try"] = False
            elif f["pending_cond"]:
                f["cond_depths"].append(f["depth"])
                if f["pending_dead_cond"]:
                    f["dead_cond_depths"].add(f["depth"])
                if f["pending_loop_kind"] in ("while", "for", "switch"):
                    f["loop_stack"].append(
                        {"kind": f["pending_loop_kind"], "depth": f["depth"], "had_break": False, "had_continue": False}
                    )
                f["pending_cond"] = False
                f["pending_dead_cond"] = False
                f["pending_loop_kind"] = None
            i += 1
            continue
        if ch == "}":
            if len(scope_stack) > base_scope_len:
                scope_stack.pop()
            if f["is_nested"] and f["depth"] == 0:
                frame_stack.pop()
                i += 1
                continue
            f["just_closed_do"] = None
            f["at_stmt_start"] = True
            d_cur = f["depth"]
            closed_is_cond = bool(f["cond_depths"] and f["cond_depths"][-1] == d_cur)
            if closed_is_cond:
                f["cond_depths"].pop()
            closed_is_loop = bool(f["loop_stack"] and f["loop_stack"][-1]["depth"] == d_cur)
            closed_is_try = d_cur in f["try_depths"]
            # An unconditional plain compound block `{ ... break/return; }` ALWAYS exits the enclosing block
            # (e.g. `case 0: { break; } return;` makes `return;` unreachable!), unlike `if`/`loop`/`try` (whose `throw`
            # transfers to its paired `catch` handler so post-`catch` statements remain reachable)!
            if d_cur in f["dead_depths"] and not closed_is_cond and not closed_is_loop and not closed_is_try and d_cur > 0:
                f["dead_depths"].add(d_cur - 1)
            f["dead_depths"].discard(d_cur)
            f["dead_cond_depths"].discard(d_cur)
            f["try_depths"].discard(d_cur)
            f["may_skip_depths"].discard(d_cur)
            f["pending_else_dead_at_depth"].pop(d_cur, None)
            f["all_prev_arms_false_at_depth"].pop(d_cur, None)
            f["short_circuit_stack"] = [e for e in f["short_circuit_stack"] if e[1] < d_cur]
            if closed_is_loop:
                closed = f["loop_stack"].pop()
                if closed["kind"] == "do":
                    # If an unresolved forward goto jumped OUT past this `do` closing brace, the tail condition is skipped!
                    if f["skipped_until_label"] is not None:
                        closed["had_break"] = True
                    f["just_closed_do"] = closed
            f["depth"] = max(0, d_cur - 1)
            i += 1
            continue
        if ch == ";":
            # Only finalize `return <expr>;` / `throw <expr>;` on the `;` belonging to THIS callable frame's depth/paren/bracket!
            pr = f["pending_return"]
            if pr is not None and (f["depth"], f["stmt_paren"], f["stmt_bracket"]) == (pr[0], pr[1], pr[2]):
                if pr[3]:
                    f["dead_depths"].add(pr[0])
                    f["dead_depths"].add(0)
                else:
                    if not pr[4]:
                        f["dead_depths"].add(pr[0])
                    # A reachable conditional early `return` may skip every subsequent statement in this function.
                    f["may_skip_depths"].add(0)
                f["pending_return"] = None
            d_cur, p_cur = f["depth"], f["stmt_paren"]
            f["short_circuit_stack"] = [e for e in f["short_circuit_stack"] if not (e[1] == d_cur and e[2] >= p_cur)]
            f["pending_cond"] = False
            f["pending_dead_cond"] = False
            f["pending_do"] = False
            f["pending_loop_kind"] = None
            f["just_closed_do"] = None
            f["at_stmt_start"] = True
            i += 1
            continue
        at_word_start = i == 0 or not (slice_txt[i - 1].isalnum() or slice_txt[i - 1] == "_")
        if at_word_start:
            # Resolve pending forward `goto <label>;` as soon as we reach `<label>:`
            if f["skipped_until_label"] is not None:
                m_lbl = _LABEL_RE.match(slice_txt, i)
                if m_lbl and m_lbl.group(1) == f["skipped_until_label"]:
                    lbl_done = m_lbl.group(1)
                    f["skipped_until_label"] = None
                    f["seen_labels"].add(lbl_done)
                    f["may_skip_until_labels"].discard(lbl_done)
                    f["at_stmt_start"] = True
                    i = m_lbl.end()
                    continue
            # Track statement-start labels `<label>:` (gated away from ternary `a ? b : c`, bitfields, and range-for)
            if (
                was_stmt_start
                and f["stmt_paren"] == 0
                and f["stmt_bracket"] == 0
                and not f["short_circuit_stack"]
            ):
                m_lbl2 = _LABEL_RE.match(slice_txt, i)
                if m_lbl2:
                    lbl2 = m_lbl2.group(1)
                    if lbl2 not in ("case", "default", "public", "private", "protected") and lbl2 not in _ISO_CPP20_KEYWORDS:
                        f["seen_labels"].add(lbl2)
                        f["may_skip_until_labels"].discard(lbl2)
                        f["at_stmt_start"] = True
                        i = m_lbl2.end()
                        continue
            # Inside a `switch (...) { ... }` body (even inside nested compound `{ case int{1}: ... }` braces!),
            # each `case <const-expr>:` / `default:` starts a fresh reachable entry belonging to that innermost `switch`,
            # clearing dead_depths ONLY at/inside the switch depth while preserving any outer dead depth!
            innermost_sw = next((e for e in reversed(f["loop_stack"]) if e["kind"] == "switch"), None)
            if f["skipped_until_label"] is None and innermost_sw is not None:
                sw_end = _match_switch_label(slice_txt, i)
                if sw_end is not None:
                    while t_idx < n_targets and next_rel < sw_end:
                        results[sorted_targets[t_idx]] = _is_cond_now()
                        t_idx += 1
                        if t_idx < n_targets:
                            next_rel = sorted_targets[t_idx] - base_offset
                    sw_depth = innermost_sw["depth"]
                    f["dead_depths"] = {d for d in f["dead_depths"] if d < sw_depth}
                    f["pending_cond"] = False
                    f["pending_dead_cond"] = False
                    f["at_stmt_start"] = True
                    i = sw_end
                    continue
            m_goto = _GOTO_RE.match(slice_txt, i)
            if m_goto:
                # Only reachable non-dead control transfers may update loop/function reachability state!
                if (
                    not f["dead_depths"]
                    and not f["dead_cond_depths"]
                    and not f["pending_dead_cond"]
                    and f["skipped_until_label"] is None
                ):
                    lbl_name = m_goto.group(1)
                    if not f["pending_cond"] and not f["cond_depths"]:
                        f["skipped_until_label"] = lbl_name
                    else:
                        if not f["pending_cond"]:
                            f["dead_depths"].add(f["depth"])
                        # Conditional forward goto may skip statements until `<lbl_name>:` is reached.
                        if lbl_name not in f["seen_labels"]:
                            f["may_skip_until_labels"].add(lbl_name)
                        # Conditional goto inside a `do` block may exit early
                        for entry in f["loop_stack"]:
                            if entry["kind"] == "do":
                                entry["had_break"] = True
                                f["may_skip_depths"].add(entry["depth"])
                i = m_goto.end()
                continue
            m_alt_sc = _ALT_SC_KW_RE.match(slice_txt, i)
            if m_alt_sc:
                if not f["dead_depths"] and f["skipped_until_label"] is None:
                    _apply_short_circuit_token(
                        f["short_circuit_stack"],
                        _ALT_SC_OPERATORS[m_alt_sc.group(0)],
                        f["depth"],
                        f["stmt_paren"],
                        f["stmt_bracket"],
                        f["stmt_angle"],
                    )
                i = m_alt_sc.end()
                continue
            m_try = _TRY_KW_RE.match(slice_txt, i)
            if m_try:
                f["pending_try"] = True
                f["just_closed_do"] = None
                i = m_try.end()
                continue
            m_ex = _EARLY_EXIT_RE.match(slice_txt, i)
            if m_ex:
                kw = m_ex.group(0)
                # Only reachable non-dead `break`/`continue`/`return`/`throw` may update reachability state!
                if (
                    not f["dead_depths"]
                    and not f["dead_cond_depths"]
                    and not f["pending_dead_cond"]
                    and f["skipped_until_label"] is None
                ):
                    if kw == "return":
                        # Expressions inside `return <expr>;` execute BEFORE returning; defer dead/may_skip updates until `;`!
                        f["pending_return"] = (
                            f["depth"],
                            f["stmt_paren"],
                            f["stmt_bracket"],
                            not f["cond_depths"] and not f["pending_cond"],
                            bool(f["pending_cond"]),
                        )
                        for entry in f["loop_stack"]:
                            if entry["kind"] == "do":
                                entry["had_break"] = True
                                f["may_skip_depths"].add(entry["depth"])
                        if f["pending_do"]:
                            f["just_closed_do"] = {"kind": "do", "depth": f["depth"], "had_break": True, "had_continue": False}
                    elif kw == "throw":
                        # C++ exception unwinding is fail-safe conservative (`WARN`): any reachable `throw` may bypass
                        # subsequent statements (never fabricating `FAIL` via speculative `catch`-type matching!).
                        f["may_skip_depths"].add(0)
                        for entry in f["loop_stack"]:
                            if entry["kind"] == "do":
                                entry["had_break"] = True
                                f["may_skip_depths"].add(entry["depth"])
                    elif kw == "break":
                        if not f["pending_cond"]:
                            f["dead_depths"].add(f["depth"])
                        if f["loop_stack"]:
                            target_loop = f["loop_stack"][-1]
                            target_loop["had_break"] = True
                            if target_loop["kind"] == "do":
                                f["may_skip_depths"].add(target_loop["depth"])
                        elif f["pending_do"]:
                            f["just_closed_do"] = {"kind": "do", "depth": f["depth"], "had_break": True, "had_continue": False}
                        else:
                            # `break` targeting an enclosing loop/switch outside this scanned sub-block exits the sub-block!
                            if not f["cond_depths"] and not f["pending_cond"]:
                                f["dead_depths"].add(0)
                            else:
                                f["may_skip_depths"].add(0)
                    elif kw == "continue":
                        if not f["pending_cond"]:
                            f["dead_depths"].add(f["depth"])
                        found_loop = False
                        for entry in reversed(f["loop_stack"]):
                            if entry["kind"] in ("do", "while", "for"):
                                entry["had_continue"] = True
                                if entry["kind"] == "do":
                                    f["may_skip_depths"].add(entry["depth"])
                                found_loop = True
                                break
                        if not found_loop:
                            # `continue` targeting an enclosing loop outside this scanned sub-block (even from inside a `switch`!) exits it!
                            if not f["cond_depths"] and not f["pending_cond"]:
                                f["dead_depths"].add(0)
                            else:
                                f["may_skip_depths"].add(0)
                i = m_ex.end()
                continue
            m_do = _DO_KW_RE.match(slice_txt, i)
            if m_do:
                f["pending_do"] = True
                f["just_closed_do"] = None
                i = m_do.end()
                continue
            m = _COND_STMT_RE.match(slice_txt, i)
            if m:
                matched_kw = " ".join(m.group(0).split("(")[0].split())
                j = m.end()
                paren = 1
                while j < n and paren > 0:
                    if slice_txt[j] == "(":
                        paren += 1
                    elif slice_txt[j] == ")":
                        paren -= 1
                    j += 1
                # Evaluate any targets lying INSIDE this condition `(...)` in ONE batch!
                # Note: when `paren > 0`, `j == n == max_target - base_offset`, so `next_rel == j` IS inside `(...)`!
                in_cond_targets: list[int] = []
                while t_idx < n_targets and (next_rel < j or (paren > 0 and next_rel <= j)):
                    in_cond_targets.append(sorted_targets[t_idx])
                    t_idx += 1
                    if t_idx < n_targets:
                        next_rel = sorted_targets[t_idx] - base_offset
                if in_cond_targets:
                    outer_already_cond = _is_cond_now() or matched_kw.startswith("else if") or matched_kw == "catch"
                    if outer_already_cond:
                        for t_off in in_cond_targets:
                            results[t_off] = True
                    else:
                        sc_map = _classify_cond_prefix_short_circuited(
                            text,
                            base_offset + m.end(),
                            in_cond_targets,
                            scope_stack,
                            ns_envs,
                            ns_using_directives,
                            member_templates,
                            member_values,
                            is_for=(matched_kw == "for"),
                        )
                        is_do_tail = matched_kw == "while" and f["just_closed_do"] is not None
                        do_broke = bool(is_do_tail and f["just_closed_do"]["had_break"])
                        for t_off in in_cond_targets:
                            results[t_off] = bool(do_broke or sc_map[t_off])
                if paren > 0:
                    # Reached end of `slice_txt` inside unclosed `(...)`; remaining targets were already classified above
                    break
                # Balanced `(...)` completed BEFORE subsequent targets
                cond_raw_txt = slice_txt[m.end() : j - 1]
                d_hdr = f["depth"]
                is_do_tail_hdr = matched_kw == "while" and f["just_closed_do"] is not None
                if is_do_tail_hdr:
                    f["just_closed_do"] = None
                    f["pending_cond"] = False
                    f["pending_dead_cond"] = False
                    f["pending_loop_kind"] = None
                elif matched_kw == "catch":
                    # `catch` handlers always stay conditional (never promoting speculative catch-type matches to `FAIL`).
                    f["pending_cond"] = True
                    f["pending_loop_kind"] = None
                    f["just_closed_do"] = None
                    f["at_stmt_start"] = True
                else:
                    is_const_false_hdr = False
                    is_const_true_if_hdr = False
                    if matched_kw in ("if", "if constexpr", "else if", "else if constexpr"):
                        cond_check_txt = cond_raw_txt.rsplit(";", 1)[-1]
                        cond_norm_h = _norm_cond_expr(cond_check_txt)
                        if matched_kw in ("if", "if constexpr"):
                            is_const_false_hdr = cond_norm_h in _CONST_FALSE_CONDITIONS
                            is_const_true_if_hdr = cond_norm_h in _CONST_TRUE_CONDITIONS
                            f["pending_else_dead_at_depth"][d_hdr] = is_const_true_if_hdr
                            f["all_prev_arms_false_at_depth"][d_hdr] = is_const_false_hdr
                        else:
                            prior_else_dead = f["pending_else_dead_at_depth"].get(d_hdr, False)
                            prev_all_false = f["all_prev_arms_false_at_depth"].get(d_hdr, False)
                            if prior_else_dead:
                                is_const_false_hdr = True
                                f["all_prev_arms_false_at_depth"][d_hdr] = False
                            elif prev_all_false and cond_norm_h in _CONST_TRUE_CONDITIONS:
                                # All prior arms were constant-false and this `else if` is constant-true -> guaranteed!
                                is_const_true_if_hdr = True
                                f["pending_else_dead_at_depth"][d_hdr] = True
                                f["all_prev_arms_false_at_depth"][d_hdr] = False
                            elif cond_norm_h in _CONST_FALSE_CONDITIONS:
                                is_const_false_hdr = True
                                f["all_prev_arms_false_at_depth"][d_hdr] = prev_all_false
                            else:
                                f["pending_else_dead_at_depth"][d_hdr] = cond_norm_h in _CONST_TRUE_CONDITIONS
                                f["all_prev_arms_false_at_depth"][d_hdr] = False
                    elif matched_kw == "while":
                        is_const_false_hdr = _norm_cond_expr(cond_raw_txt) in _CONST_FALSE_CONDITIONS
                    elif matched_kw == "for":
                        for_parts_h = cond_raw_txt.split(";")
                        if len(for_parts_h) == 3 and _norm_cond_expr(for_parts_h[1]) in _CONST_FALSE_CONDITIONS:
                            is_const_false_hdr = True
                    if is_const_true_if_hdr and not f["pending_cond"] and not f["pending_dead_cond"]:
                        # `if (true)` or `if (false) ... else if (true)` executes its controlled statement unconditionally!
                        f["pending_cond"] = False
                        f["pending_loop_kind"] = None
                        f["just_closed_do"] = None
                        f["at_stmt_start"] = True
                    else:
                        f["pending_cond"] = True
                        f["pending_dead_cond"] = bool(f["pending_dead_cond"] or is_const_false_hdr)
                        f["pending_loop_kind"] = matched_kw if matched_kw in ("while", "for", "switch") else None
                        f["just_closed_do"] = None
                        f["at_stmt_start"] = True
                i = j
                continue
            m_np = _COND_NO_PAREN_RE.match(slice_txt, i)
            if m_np:
                d_np = f["depth"]
                prior_dead_np = f["pending_else_dead_at_depth"].pop(d_np, False)
                prev_all_false_np = f["all_prev_arms_false_at_depth"].pop(d_np, False)
                if prior_dead_np:
                    f["pending_cond"] = True
                    f["pending_dead_cond"] = True
                elif prev_all_false_np and not f["pending_cond"] and not f["pending_dead_cond"]:
                    # All prior arms were constant-false (`if (false) ... else ...`) -> `else` executes unconditionally!
                    f["pending_cond"] = False
                else:
                    f["pending_cond"] = True
                f["pending_loop_kind"] = None
                f["just_closed_do"] = None
                f["at_stmt_start"] = True
                i = m_np.end()
                continue
        f["just_closed_do"] = None
        i += 1
    final_is_cond = _is_cond_now()
    while t_idx < n_targets:
        results[sorted_targets[t_idx]] = final_is_cond
        t_idx += 1
    return results


def _is_offset_in_conditional(
    text: str,
    body_start: int,
    target_offset: int,
    *,
    precomputed_spans: list[tuple[int, int, str, int]] | None = None,
    env_cache: dict[int, Any] | None = None,
) -> bool:
    """Return True if `target_offset` inside a function body is NOT guaranteed to execute unconditionally."""
    return _classify_offsets_in_conditional(
        text,
        body_start,
        [target_offset],
        precomputed_spans=precomputed_spans,
        env_cache=env_cache,
    )[target_offset]


def _scan_beginner_firmware_signals(
    path: str,
    active_code_lines: list[str],
    defines: dict[str, tuple[str, str, int]],
    *,
    char_phys_lines: list[int] | None = None,
) -> dict[str, list[dict[str, Any]]]:
    """Scan comment/string/#if0-stripped code for strapping pins, Wi-Fi start/stop, ADC2 reads, and UART baud.

    Uses exact brace-span function definitions (`scope_kind` + monotonic `scope_id`), character offsets, and
    per-character physical line mapping so C++ spliced lines still report exact original 1-based physical lines.
    """
    strapping: list[dict[str, Any]] = []
    wifi_starts: list[dict[str, Any]] = []
    wifi_stops: list[dict[str, Any]] = []
    adc2_reads: list[dict[str, Any]] = []
    uart_bauds: list[dict[str, Any]] = []

    full_text = "\n".join(active_code_lines)
    line_offsets = _build_line_offsets(active_code_lines)
    func_spans, span_qual_by_id = _index_function_spans_detailed(full_text, anon_tag_prefix=path)
    sorted_spans = sorted(func_spans, key=lambda s: s[0])
    sorted_span_starts = [s[0] for s in sorted_spans]
    initial_env_cache: dict[int, Any] = {}

    def _phys_line(off: int, fallback_ln: int) -> int:
        if char_phys_lines is not None and 0 <= off < len(char_phys_lines):
            return char_phys_lines[off]
        return fallback_ln

    def _locate_func_span(off: int) -> tuple[str, int, int | None]:
        """Return `(scope_kind, scope_id, body_start_or_None)` in O(log F)."""
        idx = bisect.bisect_right(sorted_span_starts, off) - 1
        if idx >= 0:
            b_start, b_end, kind, def_id = sorted_spans[idx]
            if b_start <= off < b_end:
                if kind == "degraded" or def_id <= 0:
                    return "degraded", 0, None
                return kind, def_id, b_start
        return "global", 0, None

    # First collect all Wi-Fi start/stop and ADC2 read events and batch-classify conditionality ONCE per function!
    pending_cond_by_body: dict[int, list[tuple[dict[str, Any], int]]] = {}

    def _register_event(ev_list: list[dict[str, Any]], ev: dict[str, Any], abs_off: int) -> None:
        s_kind, s_id, b_start = _locate_func_span(abs_off)
        ev["scope"] = s_kind
        ev["scope_id"] = s_id
        if b_start is None:
            ev["conditional"] = s_kind == "degraded"
        else:
            ev["conditional"] = False
            pending_cond_by_body.setdefault(b_start, []).append((ev, abs_off))
        ev_list.append(ev)

    # Scan Wi-Fi start/stop and ADC2 reads over full_text (handling multi-line calls like WiFi.disconnect(\n true\n) cleanly!)
    for wm in _WIFI_ACTIVE_RE.finditer(full_text):
        abs_off = wm.start()
        ln, col = _offset_to_line_col(abs_off, line_offsets)
        if active_code_lines[ln - 1].lstrip().startswith("#"):
            continue
        _register_event(
            wifi_starts,
            {
                "token": wm.group(0).rstrip("(").strip(),
                "file": path,
                "line": _phys_line(abs_off, ln),
                "col": col,
                "offset": abs_off,
            },
            abs_off,
        )

    for sm in _WIFI_STOP_RE.finditer(full_text):
        abs_off = sm.start()
        ln, col = _offset_to_line_col(abs_off, line_offsets)
        if active_code_lines[ln - 1].lstrip().startswith("#"):
            continue
        _register_event(
            wifi_stops,
            {
                "token": re.sub(r"\s+", " ", sm.group(0)).strip(),
                "file": path,
                "line": _phys_line(abs_off, ln),
                "col": col,
                "offset": abs_off,
            },
            abs_off,
        )

    for am in _ANALOG_READ_RE.finditer(full_text):
        abs_off = am.start()
        ln, col = _offset_to_line_col(abs_off, line_offsets)
        if active_code_lines[ln - 1].lstrip().startswith("#"):
            continue
        pin_num = _resolve_int(am.group(1), defines)
        if pin_num in ESP32_CLASSIC_ADC2_GPIOS:
            _register_event(
                adc2_reads,
                {
                    "gpio": pin_num,
                    "channel": None,
                    "token": f"analogRead({am.group(1)})",
                    "file": path,
                    "line": _phys_line(abs_off, ln),
                    "col": col,
                    "offset": abs_off,
                },
                abs_off,
            )

    for cm in _ADC2_GET_RAW_RE.finditer(full_text):
        abs_off = cm.start()
        ln, col = _offset_to_line_col(abs_off, line_offsets)
        if active_code_lines[ln - 1].lstrip().startswith("#"):
            continue
        ch = _safe_parse_int(cm.group(1), 10)
        if ch is None:
            continue
        gpio = ESP32_CLASSIC_ADC2_CHANNEL_TO_GPIO.get(ch)
        _register_event(
            adc2_reads,
            {
                "gpio": gpio,
                "channel": ch,
                "token": f"adc2_get_raw(ADC2_CHANNEL_{ch})",
                "file": path,
                "line": _phys_line(abs_off, ln),
                "col": col,
                "offset": abs_off,
            },
            abs_off,
        )

    for b_start_k, items in pending_cond_by_body.items():
        cond_map = _classify_offsets_in_conditional(
            full_text,
            b_start_k,
            [off for _, off in items],
            precomputed_spans=func_spans,
            env_cache=initial_env_cache,
        )
        for ev, off in items:
            ev["conditional"] = cond_map[off]

    for line_no, line in enumerate(active_code_lines, start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        base_off = line_offsets[line_no - 1]

        # Strapping pins used in GPIO APIs (mapped via per-char physical line map!)
        for pat in (_PINMODE_ANY_RE, _DIGITAL_WRITE_RE, _DIGITAL_READ_RE, _ANALOG_READ_RE):
            for m in pat.finditer(line):
                pin_num = _resolve_int(m.group(1), defines)
                if pin_num in ESP32_CLASSIC_STRAPPING_GPIOS:
                    strapping.append(
                        {"gpio": pin_num, "token": m.group(1), "file": path, "line": _phys_line(base_off + m.start(), line_no)}
                    )
        for bm in _WIRE_BEGIN_RE.finditer(line):
            bm_ln = _phys_line(base_off + bm.start(), line_no)
            for grp in (bm.group(1), bm.group(2)):
                pin_num = _resolve_int(grp, defines)
                if pin_num in ESP32_CLASSIC_STRAPPING_GPIOS:
                    strapping.append({"gpio": pin_num, "token": grp, "file": path, "line": bm_ln})

        # UART baud rate extraction (Serial.begin(0) is LEGAL auto-baud!)
        for sm in _SERIAL_BEGIN_RE.finditer(line):
            baud_val = _resolve_int(sm.group(2), defines)
            if baud_val is not None:
                port = f"Serial{sm.group(1) or ''}"
                uart_bauds.append(
                    {
                        "baud": baud_val,
                        "port": port,
                        "token": f"{port}.begin({sm.group(2)})",
                        "file": path,
                        "line": _phys_line(base_off + sm.start(), line_no),
                    }
                )
        for um in _UART_BAUD_FIELD_RE.finditer(line):
            baud_val = _resolve_int(um.group(1), defines)
            if baud_val is not None:
                uart_bauds.append(
                    {
                        "baud": baud_val,
                        "port": "UART",
                        "token": f"baud_rate={um.group(1)}",
                        "file": path,
                        "line": _phys_line(base_off + um.start(), line_no),
                    }
                )

    return {
        "strapping_pin_usages": strapping,
        "wifi_active_starts": wifi_starts,
        "wifi_stops": wifi_stops,
        "adc2_reads": adc2_reads,
        "uart_bauds": uart_bauds,
        "_scan_meta": {
            "path": path,
            "full_text": full_text,
            "active_lines": active_code_lines,
            "line_offsets": line_offsets,
            "phys_map": char_phys_lines,
            "func_spans": func_spans,
            "span_qual_by_id": span_qual_by_id,
            "initial_env_cache": initial_env_cache,
        },
    }


def _mask_spans_with_spaces(text: str, spans: list[tuple[int, int, str, int]]) -> str:
    """Replace function bodies with a same-length `;   ...` terminator so character offsets stay exact
    while resetting outer declaration boundaries after preceding functions (e.g. `void idle() {}`)."""
    if not spans:
        return text
    chunks: list[str] = []
    pos = 0
    for s_start, s_end, s_kind, s_id in spans:
        if s_id <= 0 or s_kind == "degraded" or s_start < pos:
            continue
        chunks.append(text[pos:s_start])
        span_len = s_end - s_start
        chunks.append((";" + " " * (span_len - 1)) if span_len > 0 else "")
        pos = s_end
    chunks.append(text[pos:])
    return "".join(chunks)


_TYPE_ALIAS_LEAD_SPEC_WORDS = frozenset(
    {"const", "volatile", "struct", "class", "union", "typename"}
)


def _parse_simple_type_alias_target(rhs: str) -> tuple[str, bool] | None:
    """Parse a simple C++ type alias RHS (e.g. `Radio`, `const ::Device::Radio*`, `Radio[1]`) into
    `(qualified_type, is_global_rooted)`, returning None for builtins, templates, or function pointers."""
    s = rhs.strip()
    if not s or "<" in s or "(" in s or ")" in s:
        return None
    k = len(s) - 1
    # Strip trailing array dimensions `[...]`, pointers/refs `*`/`&`, and cv-qualifiers
    while k >= 0:
        while k >= 0 and s[k].isspace():
            k -= 1
        if k < 0:
            return None
        ch = s[k]
        if ch == "]":
            op_sq = _skip_balanced_backward(s, k, "[", "]")
            if op_sq < 0:
                return None
            k = op_sq - 1
            continue
        if ch in ("*", "&"):
            k -= 1
            continue
        w, prev_k = _read_word_backward(s, k)
        if w in ("const", "volatile"):
            k = prev_k
            continue
        break
    if k < 0:
        return None
    last_seg, k = _read_word_backward(s, k)
    if not last_seg or last_seg in _ISO_CPP20_KEYWORDS:
        return None
    segs: list[str] = [last_seg]
    global_rooted = False
    while k >= 0:
        while k >= 0 and s[k].isspace():
            k -= 1
        if k >= 1 and s[k] == ":" and s[k - 1] == ":":
            k -= 2
            while k >= 0 and s[k].isspace():
                k -= 1
            prev_seg, next_k = _read_word_backward(s, k)
            if prev_seg and prev_seg not in _ISO_CPP20_KEYWORDS:
                segs.append(prev_seg)
                if len(segs) > _MAX_CONTAINER_DEPTH:
                    return None
                k = next_k
                continue
            global_rooted = True
            break
        break
    # Allow only leading cv/tag/typename specifiers before the target type
    while k >= 0:
        while k >= 0 and s[k].isspace():
            k -= 1
        if k < 0:
            break
        w, prev_k = _read_word_backward(s, k)
        if w in _TYPE_ALIAS_LEAD_SPEC_WORDS:
            k = prev_k
            continue
        return None
    segs.reverse()
    return "::".join(segs), global_rooted


def _extract_typedef_alias_pair(inner: str) -> tuple[str, str, bool] | None:
    """Parse `inner` of `typedef <inner>;` into `(alias_name, target_type, target_global_rooted)`."""
    s = inner.strip()
    if not s or "(" in s or ")" in s or "<" in s or "," in s:
        return None
    k = len(s) - 1
    while k >= 0 and s[k].isspace():
        k -= 1
    while k >= 0 and s[k] == "]":
        op_sq = _skip_balanced_backward(s, k, "[", "]")
        if op_sq < 0:
            return None
        k = op_sq - 1
        while k >= 0 and s[k].isspace():
            k -= 1
    alias_name, prev_k = _read_word_backward(s, k)
    if not alias_name or alias_name in _ISO_CPP20_KEYWORDS or prev_k < 0:
        return None
    parsed = _parse_simple_type_alias_target(s[: prev_k + 1])
    if parsed is None:
        return None
    return alias_name, parsed[0], parsed[1]


def _build_container_span_index(
    container_spans: list[tuple[int, int, tuple[str, ...]]],
) -> tuple[list[int], list[tuple[int, int, tuple[str, ...]]]]:
    """Build an O(C log C) transition table for O(log C) innermost half-open `[s_start, s_end)` container lookup."""
    ordered = sorted(container_spans, key=lambda s: (s[0], -s[1]))
    positions: list[int] = []
    active_vals: list[tuple[int, int, tuple[str, ...]]] = []
    stk: list[tuple[int, int, tuple[str, ...]]] = []

    def _emit(p: int, val: tuple[int, int, tuple[str, ...]]) -> None:
        if positions and positions[-1] == p:
            active_vals[-1] = val
        else:
            positions.append(p)
            active_vals.append(val)

    for sp in ordered:
        s_start = sp[0]
        while stk and stk[-1][1] <= s_start:
            ended = stk.pop()
            if stk:
                _emit(ended[1], stk[-1])
        stk.append(sp)
        _emit(s_start, sp)
    while len(stk) > 1:
        ended = stk.pop()
        _emit(ended[1], stk[-1])
    return positions, active_vals


def _lookup_container_span(
    off: int,
    positions: list[int],
    active_vals: list[tuple[int, int, tuple[str, ...]]],
    fallback: tuple[int, int, tuple[str, ...]],
) -> tuple[int, int, tuple[str, ...]]:
    idx = bisect.bisect_right(positions, off) - 1
    if idx < 0:
        return fallback
    return active_vals[idx]


_DEGRADED_NS_SENTINEL: tuple[str, ...] = ("<degraded>",)
_DEGRADED_STOP_QUAL = "<degraded_stop>"


def _collect_scoped_outer_directives(
    outer_masked: str,
    *,
    anon_tag_prefix: str = "",
) -> tuple[
    list[tuple[int, int, tuple[str, ...], int, bool, tuple[str, ...]]],
    list[tuple[int, int, tuple[str, ...], int, str, bool, tuple[str, ...]]],
    list[tuple[int, int, tuple[str, ...], int, str, str, bool]],
    list[tuple[int, int, tuple[str, ...], int, str]],
    list[tuple[int, tuple[str, ...]]],
    tuple[list[int], list[tuple[int, int, tuple[str, ...]]]],
]:
    """Collect file/namespace-scoped `using namespace X;`, `namespace Alias = Target;`,
    `using Alias = Target;` / `typedef Target Alias;`, concrete `struct`/`class`/`union` tag declarations,
    namespace container opening offsets, and an O(log C) container-span lookup index."""
    n = len(outer_masked)
    brace_match: dict[int, int] = {}
    brace_stack: list[int] = []
    for pos, ch in enumerate(outer_masked):
        if ch == "{":
            brace_stack.append(pos)
        elif ch == "}" and brace_stack:
            brace_match[brace_stack.pop()] = pos

    # Build container spans (start, end, scope_path) iteratively — O(N), zero recursion
    container_spans: list[tuple[int, int, tuple[str, ...]]] = [(0, n, ())]
    ns_decl_spans: list[tuple[int, tuple[str, ...]]] = []
    # Stack tuple: (start, end, depth, cpath, in_ns_only)
    stack: list[tuple[int, int, int, tuple[str, ...], bool]] = [(0, n, 0, (), True)]
    while stack:
        start, end, depth, cpath, in_ns_only = stack.pop()
        decl_start = start
        p_d = b_d = 0
        i = start
        while i < end:
            ch = outer_masked[i]
            if ch == "(":
                p_d += 1
            elif ch == ")":
                p_d = max(0, p_d - 1)
            elif ch == "[":
                b_d += 1
            elif ch == "]":
                b_d = max(0, b_d - 1)
            elif ch == ";" and p_d == 0 and b_d == 0:
                decl_start = i + 1
            elif ch == "{" and p_d == 0 and b_d == 0:
                close_b = brace_match.get(i)
                if close_b is None or close_b >= end:
                    break
                hdr_no_brace = outer_masked[decl_start:i]
                if _CONTAINER_HEADER_RE.search(hdr_no_brace) and not _has_top_level_paren(hdr_no_brace):
                    added_segs, _ = _extract_container_path_segments(
                        hdr_no_brace, open_brace_off=i, anon_tag_prefix=anon_tag_prefix
                    )
                    next_depth = depth + max(1, len(added_segs))
                    if next_depth <= _MAX_CONTAINER_DEPTH and added_segs != ("<degraded>",):
                        child_path = cpath + added_segs
                        is_ns_hdr = bool(in_ns_only and _NS_CONTAINER_NAME_RE.search(hdr_no_brace))
                        if is_ns_hdr and child_path and "<anon>" not in child_path:
                            ns_decl_spans.append((i, child_path))
                        container_spans.append((i, close_b + 1, child_path))
                        stack.append((i + 1, close_b, next_depth, child_path, is_ns_hdr))
                i = close_b + 1
                decl_start = i
                continue
            i += 1

    c_positions, c_active_vals = _build_container_span_index(container_spans)
    root_container: tuple[int, int, tuple[str, ...]] = (0, n, ())

    using_dirs: list[tuple[int, int, tuple[str, ...], int, bool, tuple[str, ...]]] = []
    for um in _USING_NS_DIRECTIVE_RE.finditer(outer_masked):
        u_off = um.start()
        s_start, s_end, s_path = _lookup_container_span(u_off, c_positions, c_active_vals, root_container)
        u_is_global = bool(um.group(1))
        if um.group(2).count("::") >= _MAX_CONTAINER_DEPTH:
            using_dirs.append((s_start, s_end, s_path, u_off, u_is_global, _DEGRADED_NS_SENTINEL))
            continue
        u_segs = tuple(s.strip() for s in um.group(2).split("::") if s.strip())
        if u_segs:
            using_dirs.append((s_start, s_end, s_path, u_off, u_is_global, u_segs))

    alias_dirs: list[tuple[int, int, tuple[str, ...], int, str, bool, tuple[str, ...]]] = []
    for am in _NS_ALIAS_SIMPLE_RE.finditer(outer_masked):
        a_off = am.start()
        s_start, s_end, s_path = _lookup_container_span(a_off, c_positions, c_active_vals, root_container)
        t_is_global = bool(am.group(2))
        if am.group(3).count("::") >= _MAX_CONTAINER_DEPTH:
            alias_dirs.append((s_start, s_end, s_path, a_off, am.group(1), t_is_global, _DEGRADED_NS_SENTINEL))
            continue
        t_segs = tuple(s.strip() for s in am.group(3).split("::") if s.strip())
        if t_segs:
            alias_dirs.append((s_start, s_end, s_path, a_off, am.group(1), t_is_global, t_segs))

    type_alias_dirs: list[tuple[int, int, tuple[str, ...], int, str, str, bool]] = []
    for um in _USING_TYPE_ALIAS_RE.finditer(outer_masked):
        a_name = um.group(1)
        if a_name in _ISO_CPP20_KEYWORDS:
            continue
        parsed = _parse_simple_type_alias_target(um.group(2))
        if parsed is not None:
            t_off = um.start()
            s_start, s_end, s_path = _lookup_container_span(t_off, c_positions, c_active_vals, root_container)
            type_alias_dirs.append((s_start, s_end, s_path, t_off, a_name, parsed[0], parsed[1]))
    for tdm in _TYPEDEF_TYPE_ALIAS_RE.finditer(outer_masked):
        pair = _extract_typedef_alias_pair(tdm.group(1))
        if pair is not None:
            t_off = tdm.start()
            s_start, s_end, s_path = _lookup_container_span(t_off, c_positions, c_active_vals, root_container)
            type_alias_dirs.append((s_start, s_end, s_path, t_off, pair[0], pair[1], pair[2]))
    # Support outer `typedef struct [Name] { ... } Alias;` (both named and anonymous struct/class/union typedefs!)
    if "typedef" in outer_masked and ("struct" in outer_masked or "class" in outer_masked or "union" in outer_masked):
        for tm_td in _LOCAL_TAG_HDR_RE.finditer(outer_masked):
            prev_kw_td, _ = _read_word_backward(outer_masked, tm_td.start() - 1)
            if prev_kw_td != "typedef":
                continue
            p_td = tm_td.end()
            while p_td < n and outer_masked[p_td].isspace():
                p_td += 1
            tname_td = ""
            mn_td = _IDENT_AT_RE.match(outer_masked, p_td)
            if mn_td and mn_td.group(0) not in _ISO_CPP20_KEYWORDS:
                tname_td = mn_td.group(0)
                p_td = mn_td.end()
            while p_td < n and outer_masked[p_td] not in ("{", ";"):
                if outer_masked[p_td] == "<":
                    gt_td = _skip_template_angle_forward(outer_masked, p_td)
                    if gt_td < 0 or gt_td >= n:
                        p_td = n
                        break
                    p_td = gt_td + 1
                    continue
                p_td += 1
            if p_td >= n or outer_masked[p_td] != "{":
                continue
            cb_td = brace_match.get(p_td)
            if cb_td is None or cb_td >= n:
                continue
            tag_target_td = tname_td or f"<anon_tag:{anon_tag_prefix}:{p_td}>"
            s_start, s_end, s_path = _lookup_container_span(tm_td.start(), c_positions, c_active_vals, root_container)
            for v_off_td, v_name_td in _extract_trailing_tag_declarators(outer_masked, cb_td, n, brace_match=brace_match):
                type_alias_dirs.append((s_start, s_end, s_path, v_off_td, v_name_td, tag_target_td, False))
    type_alias_dirs.sort(key=lambda item: item[3])

    tag_type_decls: list[tuple[int, int, tuple[str, ...], int, str]] = []
    for tm in _TAG_CONTAINER_NAME_RE.finditer(outer_masked):
        tname = tm.group(1)
        if tname in _ISO_CPP20_KEYWORDS:
            continue
        t_off = tm.start()
        s_start, s_end, s_path = _lookup_container_span(t_off, c_positions, c_active_vals, root_container)
        tag_type_decls.append((s_start, s_end, s_path, t_off, tname))

    using_decls: list[tuple[int, int, tuple[str, ...], int, bool, tuple[str, ...], str]] = []
    for ud_off, ud_body in _iter_using_decl_stmts(outer_masked):
        s_start, s_end, s_path = _lookup_container_span(ud_off, c_positions, c_active_vals, root_container)
        for is_g, q_segs, leaf in _extract_using_decl_items(ud_body):
            using_decls.append((s_start, s_end, s_path, ud_off, is_g, q_segs, leaf))

    return using_dirs, alias_dirs, type_alias_dirs, tag_type_decls, ns_decl_spans, (c_positions, c_active_vals), using_decls


def _build_nested_span_index(
    ft: str,
    scan_start: int,
    scan_end: int,
    open_ch: str,
    close_ch: str,
    *,
    strict_inside: bool,
) -> tuple[list[int], list[tuple[int, int] | None], dict[int, int]]:
    """Build an O(N) matched-delimiter map and an O(log N) innermost-enclosing-span lookup index.

    Returns `(positions, spans, match_map)`. For any offset `off`, `_lookup_nested_span(off, positions, spans)`
    returns the smallest matched `(open_pos, close_pos)` enclosing `off` (`open_pos < off < close_pos` when
    `strict_inside=True`, or `open_pos <= off <= close_pos` when `strict_inside=False`), or `None`.
    """
    match_map: dict[int, int] = {}
    stk: list[int] = []
    for pos in range(scan_start, scan_end):
        ch = ft[pos]
        if ch == open_ch:
            stk.append(pos)
        elif ch == close_ch and stk:
            match_map[stk.pop()] = pos

    positions: list[int] = []
    spans: list[tuple[int, int] | None] = []
    active_stack: list[tuple[int, int]] = []

    def _emit(p: int, val: tuple[int, int] | None) -> None:
        if positions and positions[-1] == p:
            spans[-1] = val
        else:
            positions.append(p)
            spans.append(val)

    _emit(scan_start, None)
    for pos in range(scan_start, scan_end):
        ch = ft[pos]
        if ch == open_ch and pos in match_map:
            span = (pos, match_map[pos])
            active_stack.append(span)
            if strict_inside:
                if pos + 1 < match_map[pos]:
                    _emit(pos + 1, span)
            else:
                _emit(pos, span)
        elif ch == close_ch and active_stack and active_stack[-1][1] == pos:
            active_stack.pop()
            parent = active_stack[-1] if active_stack else None
            if strict_inside:
                _emit(pos, parent)
            else:
                _emit(pos + 1, parent)

    return positions, spans, match_map


def _lookup_nested_span(
    off: int,
    positions: list[int],
    spans: list[tuple[int, int] | None],
) -> tuple[int, int] | None:
    """Return the innermost matched span enclosing `off` in O(log N), or None."""
    idx = bisect.bisect_right(positions, off) - 1
    if idx < 0:
        return None
    return spans[idx]


def _read_ctrl_keyword_before_paren(text: str, open_paren_idx: int) -> str:
    """Read the C++ control-statement keyword immediately preceding `(`, recognizing `if constexpr (`."""
    w, prev_i = _read_word_backward(text, open_paren_idx - 1)
    if w == "constexpr":
        w2, _ = _read_word_backward(text, prev_i)
        if w2 == "if":
            return "if"
    return w


def _find_ctrl_stmt_end(
    ft: str,
    open_paren_abs: int,
    body_end_abs: int,
    ctrl_kw: str,
    paren_match: dict[int, int],
    brace_match: dict[int, int],
    ctrl_end_cache: dict[int, int],
    bracket_open_to_close: dict[int, int] | None = None,
) -> int:
    """Return the exclusive end offset of a C++ control statement (`if`/`while`/`switch`/`for`/`catch`)
    starting at its header `(`, including any chained `else` / `else if` branch for `if`.

    Strictly iterative (explicit LIFO stack matching C++ dangling-`else` binding, ZERO Python recursion)
    and memoized in `ctrl_end_cache` so even thousands of nested braceless `if` statements run in O(N).
    """
    cached = ctrl_end_cache.get(open_paren_abs)
    if cached is not None:
        return cached
    close_p = paren_match.get(open_paren_abs)
    if close_p is None:
        close_p = _skip_balanced_forward(ft, open_paren_abs, "(", ")")
    if close_p < 0 or close_p >= body_end_abs:
        ctrl_end_cache[open_paren_abs] = body_end_abs
        return body_end_abs

    pos = close_p + 1
    # Stack entries: (kind, paren_open_offset_or_-1) where kind is "if", "other", or "do"
    pending: list[tuple[str, int]] = [("if" if ctrl_kw == "if" else "other", open_paren_abs)]

    while True:
        while pos < body_end_abs and ft[pos].isspace():
            pos += 1
        if pos >= body_end_abs:
            res = body_end_abs
            for _, p_key in pending:
                if p_key >= 0:
                    ctrl_end_cache[p_key] = res
            return res

        # Strip any interleaved leading C++20 attributes (`[[likely]]`, `[[unlikely]]`) and statement labels
        # (`marker:`, `default:`, `case <expr>:`) before parsing the governed block or statement.
        while pos < body_end_abs:
            while pos < body_end_abs and ft[pos].isspace():
                pos += 1
            if pos >= body_end_abs:
                break
            if ft[pos] == "[":
                # C++ attribute specifier `[ [ ... ] ]` (O(1) via precomputed bracket_open_to_close)
                nxt_b = pos + 1
                while nxt_b < body_end_abs and ft[nxt_b].isspace():
                    nxt_b += 1
                if nxt_b < body_end_abs and ft[nxt_b] == "[":
                    cl_outer = (
                        bracket_open_to_close.get(pos)
                        if bracket_open_to_close is not None
                        else _skip_balanced_forward(ft, pos, "[", "]")
                    )
                    if cl_outer is not None and cl_outer >= 0 and cl_outer < body_end_abs:
                        pos = cl_outer + 1
                        continue
                break
            m_lbl = _IDENT_AT_RE.match(ft, pos)
            if not m_lbl:
                break
            lbl_w = m_lbl.group(0)
            q_lbl = m_lbl.end()
            while q_lbl < body_end_abs and ft[q_lbl].isspace():
                q_lbl += 1
            if lbl_w == "case":
                c_scan = q_lbl
                c_pd = c_bd = 0
                found_colon = -1
                while c_scan < body_end_abs:
                    ch_c = ft[c_scan]
                    if ch_c == "(":
                        c_pd += 1
                    elif ch_c == ")":
                        c_pd = max(0, c_pd - 1)
                    elif ch_c == "[":
                        c_bd += 1
                    elif ch_c == "]":
                        c_bd = max(0, c_bd - 1)
                    elif ch_c in (";", "{", "}") and c_pd == 0 and c_bd == 0:
                        break
                    elif ch_c == ":" and c_pd == 0 and c_bd == 0:
                        if c_scan + 1 < body_end_abs and ft[c_scan + 1] == ":":
                            c_scan += 2
                            continue
                        found_colon = c_scan
                        break
                    c_scan += 1
                if found_colon >= 0:
                    pos = found_colon + 1
                    continue
                break
            if (
                q_lbl < body_end_abs
                and ft[q_lbl] == ":"
                and not (q_lbl + 1 < body_end_abs and ft[q_lbl + 1] == ":")
                and (lbl_w == "default" or lbl_w not in _ISO_CPP20_KEYWORDS)
            ):
                pos = q_lbl + 1
                continue
            break
        while pos < body_end_abs and ft[pos].isspace():
            pos += 1
        if pos >= body_end_abs:
            res = body_end_abs
            for _, p_key in pending:
                if p_key >= 0:
                    ctrl_end_cache[p_key] = res
            return res

        # Advance across one governed statement starting at `pos`
        if ft[pos] == "{":
            cl = brace_match.get(pos)
            if cl is None:
                cl = _skip_balanced_forward(ft, pos, "{", "}")
            if cl < 0 or cl >= body_end_abs:
                res = body_end_abs
                for _, p_key in pending:
                    if p_key >= 0:
                        ctrl_end_cache[p_key] = res
                return res
            pos = cl + 1
        else:
            consumed_nested = False
            m_kw = _IDENT_AT_RE.match(ft, pos)
            kw = m_kw.group(0) if m_kw else ""
            if kw in ("if", "while", "for", "switch"):
                q = m_kw.end()
                while q < body_end_abs and ft[q].isspace():
                    q += 1
                if kw == "if":
                    m_ce = _IDENT_AT_RE.match(ft, q)
                    if m_ce and m_ce.group(0) == "constexpr":
                        q = m_ce.end()
                        while q < body_end_abs and ft[q].isspace():
                            q += 1
                if q < body_end_abs and ft[q] == "(":
                    cached_nested = ctrl_end_cache.get(q)
                    if cached_nested is not None:
                        pos = cached_nested
                        consumed_nested = True
                    else:
                        cp = paren_match.get(q)
                        if cp is None:
                            cp = _skip_balanced_forward(ft, q, "(", ")")
                        if cp < 0 or cp >= body_end_abs:
                            res = body_end_abs
                            for _, p_key in pending:
                                if p_key >= 0:
                                    ctrl_end_cache[p_key] = res
                            return res
                        pending.append(("if" if kw == "if" else "other", q))
                        pos = cp + 1
                        continue
            elif kw == "do":
                pending.append(("do", -1))
                pos = m_kw.end()
                continue
            if not consumed_nested:
                # Plain braceless statement up to top-level `;` (or enclosing `}`)
                pd = bd = cd = 0
                hit_end = False
                while pos < body_end_abs:
                    c = ft[pos]
                    if c == "(":
                        pd += 1
                    elif c == ")":
                        pd = max(0, pd - 1)
                    elif c == "[":
                        bd += 1
                    elif c == "]":
                        bd = max(0, bd - 1)
                    elif c == "{":
                        cd += 1
                    elif c == "}":
                        if cd == 0:
                            hit_end = True
                            break
                        cd -= 1
                    elif c == ";" and pd == 0 and bd == 0 and cd == 0:
                        pos += 1
                        hit_end = True
                        break
                    pos += 1
                if not hit_end:
                    pos = body_end_abs

        # Current statement ended at `pos`; resolve pending `if`/`do`/`other` frames LIFO
        continue_outer = False
        while pending:
            kind, p_key = pending.pop()
            if kind == "if":
                p_next = pos
                while p_next < body_end_abs and ft[p_next].isspace():
                    p_next += 1
                m_else = _IDENT_AT_RE.match(ft, p_next)
                if m_else and m_else.group(0) == "else":
                    # Record `p_key` once its `else` branch finishes (via an "other" frame)
                    pending.append(("other", p_key))
                    pos = m_else.end()
                    continue_outer = True
                    break
                if p_key >= 0:
                    ctrl_end_cache[p_key] = min(pos, body_end_abs)
            elif kind == "do":
                p_next = pos
                while p_next < body_end_abs and ft[p_next].isspace():
                    p_next += 1
                m_w = _IDENT_AT_RE.match(ft, p_next)
                if m_w and m_w.group(0) == "while":
                    q = m_w.end()
                    while q < body_end_abs and ft[q].isspace():
                        q += 1
                    if q < body_end_abs and ft[q] == "(":
                        cp = paren_match.get(q)
                        if cp is None:
                            cp = _skip_balanced_forward(ft, q, "(", ")")
                        if cp >= 0 and cp < body_end_abs:
                            p_semi = cp + 1
                            while p_semi < body_end_abs and ft[p_semi].isspace():
                                p_semi += 1
                            pos = (p_semi + 1) if (p_semi < body_end_abs and ft[p_semi] == ";") else p_semi
            else:
                if p_key >= 0:
                    ctrl_end_cache[p_key] = min(pos, body_end_abs)
        if continue_outer:
            continue
        return min(pos, body_end_abs)


def _is_off_in_intervals(ivs: list[tuple[int, int]], cutoff_off: int, min_edge_off: int = -1) -> bool:
    """Return True iff `cutoff_off` falls inside any `(st_o, blk_o]` in sorted disjoint `ivs` (O(log L))."""
    if min_edge_off >= cutoff_off or not ivs:
        return False
    # `ivs` is sorted and disjoint: find the rightmost interval with `st_o < cutoff_off` via binary search.
    lo = 0
    hi = len(ivs)
    while lo < hi:
        mid = (lo + hi) // 2
        if ivs[mid][0] < cutoff_off:
            lo = mid + 1
        else:
            hi = mid
    idx = lo - 1
    return idx >= 0 and ivs[idx][1] >= cutoff_off


def _is_interval_covered_by_two(
    bkt: dict[Any, list[tuple[int, int]]],
    skip_k: Any,
    st: int,
    blk: int,
) -> bool:
    """Return True iff every point `t` with `st < t <= blk` is already covered by >= 2 OTHER keys in `bkt`."""
    if len(bkt) - (1 if skip_k in bkt else 0) < 2:
        return False
    pts: list[int] = [st, blk]
    for k_o, ivs_o in bkt.items():
        if k_o == skip_k:
            continue
        for os_, ob_ in ivs_o:
            if ob_ <= st or os_ >= blk:
                continue
            if st < os_ < blk:
                pts.append(os_)
            if st < ob_ < blk:
                pts.append(ob_)
    pts_u = sorted(set(pts))
    for i_p in range(len(pts_u) - 1):
        lo_p = pts_u[i_p]
        hi_p = pts_u[i_p + 1]
        cnt = 0
        for k_o, ivs_o in bkt.items():
            if k_o == skip_k:
                continue
            if any(os_ <= lo_p and ob_ >= hi_p for os_, ob_ in ivs_o):
                cnt += 1
                if cnt >= 2:
                    break
        if cnt < 2:
            return False
    return True


def _insert_reach_interval(
    bkt: dict[Any, list[tuple[int, int]]],
    cand_k: Any,
    nxt_start: int,
    nxt_block: int,
) -> tuple[bool, tuple[int, int] | None]:
    """Insert `(nxt_start, nxt_block]` into `cand_k`'s canonical sorted list of DISJOINT intervals in `bkt`
    (merging ONLY overlapping/touching intervals so intermediate gaps are NEVER filled!), while pruning any
    individual sub-interval covered at every offset by >= 2 other keys."""
    if nxt_start >= nxt_block:
        return False, None
    if _is_interval_covered_by_two(bkt, cand_k, nxt_start, nxt_block):
        return False, None
    prev_ivs = bkt.get(cand_k)
    if prev_ivs is not None:
        if any(es <= nxt_start and eb >= nxt_block for es, eb in prev_ivs):
            return False, None
        raw = sorted((*prev_ivs, (nxt_start, nxt_block)))
        merged_ivs: list[tuple[int, int]] = []
        for s_i, b_i in raw:
            if merged_ivs and s_i <= merged_ivs[-1][1]:
                merged_ivs[-1] = (merged_ivs[-1][0], max(merged_ivs[-1][1], b_i))
            else:
                merged_ivs.append((s_i, b_i))
        if merged_ivs == prev_ivs:
            return False, None
        bkt[cand_k] = merged_ivs
    else:
        if len(bkt) >= 64:
            return False, None
        merged_ivs = [(nxt_start, nxt_block)]
        bkt[cand_k] = merged_ivs
    for k_old in list(bkt):
        if k_old == cand_k:
            continue
        kept = [iv for iv in bkt[k_old] if not _is_interval_covered_by_two(bkt, k_old, iv[0], iv[1])]
        if not kept:
            del bkt[k_old]
        elif len(kept) != len(bkt[k_old]):
            bkt[k_old] = kept
    for ms, mb in bkt[cand_k]:
        if ms <= nxt_start and mb >= nxt_block:
            return True, (ms, mb)
    return True, (nxt_start, nxt_block)


def _is_outer_func_prototype_at(outer_masked: str, name_off: int, open_paren_off: int) -> bool:
    """Return True iff `outer_masked` at `name_off` is a C++ function prototype (e.g. `void off();`, `int off();`)
    rather than an initializer or expression call (e.g. `int boot = off();`, `int boot(off());`)."""
    n_m = len(outer_masked)
    stmt_start = max(
        outer_masked.rfind(";", 0, name_off),
        outer_masked.rfind("{", 0, name_off),
        outer_masked.rfind("}", 0, name_off),
    ) + 1
    prefix = outer_masked[stmt_start:name_off]
    pre_s = prefix.strip()
    if not pre_s:
        return False
    # Reject qualified calls (`Deep::off()`) or labels (`public:`), and reject any top-level `=`, `,`, `(`, or operators
    if pre_s.endswith(":"):
        return False
    first_m = _IDENT_AT_RE.match(pre_s)
    if first_m and first_m.group(0) in ("return", "using", "typedef", "namespace", "delete", "throw", "case"):
        return False
    ang = 0
    par = 0
    brk = 0
    for ch in pre_s:
        if ch == "<":
            ang += 1
        elif ch == ">" and ang > 0:
            ang -= 1
        elif ch == "(":
            if ang == 0 and brk == 0:
                return False
            par += 1
        elif ch == ")" and par > 0:
            par -= 1
        elif ch == "[":
            brk += 1
        elif ch == "]" and brk > 0:
            brk -= 1
        elif ang == 0 and par == 0 and brk == 0 and ch in ("=", ",", "?", "+", "-", "/", "%", "!", "~", "|", "^", "."):
            return False
    if not (pre_s[-1].isalnum() or pre_s[-1] in ("_", "*", "&", ">")):
        return False
    # Match `(...)` and confirm trailing prototype specifiers end cleanly at `;`
    close_p = _skip_balanced_forward(outer_masked, open_paren_off, "(", ")")
    if close_p < 0:
        return False
    j = close_p + 1
    while j < n_m and outer_masked[j].isspace():
        j += 1
    while j < n_m:
        ch_t = outer_masked[j]
        if ch_t == ";":
            return True
        if ch_t == "-" and j + 1 < n_m and outer_masked[j + 1] == ">":
            j += 2
            while j < n_m and outer_masked[j] not in (";", "{", "}", "="):
                j += 1
            return j < n_m and outer_masked[j] == ";"
        if ch_t in ("{", "}", ",", "=", "+", "-", "*", "/", "%", ".", ")", "?"):
            return False
        if ch_t == "[":
            cl_b = _skip_balanced_forward(outer_masked, j, "[", "]")
            if cl_b < 0:
                return False
            j = cl_b + 1
        elif ch_t == "(":
            cl_p = _skip_balanced_forward(outer_masked, j, "(", ")")
            if cl_p < 0:
                return False
            j = cl_p + 1
        else:
            m_t = _IDENT_AT_RE.match(outer_masked, j)
            if m_t and m_t.group(0) in ("const", "volatile", "noexcept", "override", "final", "throw"):
                j = m_t.end()
            else:
                return False
        while j < n_m and outer_masked[j].isspace():
            j += 1
    return False


_EARLY_EXIT_KW_RE = re.compile(r"\b(?:return|goto|break|continue|throw)\b")
_LOCAL_TAG_HDR_RE = re.compile(r"\b(?:struct|class|union)\b")
_BRANCH_CTRL_STMT_KWS = frozenset(
    {"if", "for", "while", "do", "switch", "try", "catch", "goto", "return", "break", "continue", "throw"}
)
_CONST_FALSE_CONDITIONS = frozenset({"false", "0", "nullptr", "NULL", "!true", "!1"})
_CONST_TRUE_CONDITIONS = frozenset({"true", "1", "!false", "!0"})


def _extract_trailing_tag_declarators(
    text: str,
    close_brace_off: int,
    limit: int,
    brace_match: dict[int, int] | None = None,
    paren_match: dict[int, int] | None = None,
    bracket_match: dict[int, int] | None = None,
) -> list[tuple[int, str]]:
    """Extract comma-separated variable/typedef declarator names immediately after `struct ... { ... }` up to `;`.

    Handles pointers (`*p`), references (`&r`), cv-qualifiers, C++11 attributes (`[[...]]`), array dimensions
    (`radio[1]`), and direct/brace/copy initializers (`radio{}`, `radio = {}`, `radio(arg)`). Iterative, O(len).
    """
    out: list[tuple[int, str]] = []
    p = close_brace_off + 1
    while p < limit:
        while p < limit and text[p].isspace():
            p += 1
        if p >= limit or text[p] == ";":
            break
        # Skip leading `*`, `&`, cv-qualifiers, and `[[...]]` attributes
        while p < limit:
            while p < limit and text[p].isspace():
                p += 1
            if p >= limit:
                return out
            ch = text[p]
            if ch in ("*", "&"):
                p += 1
                continue
            if ch == "[":
                cl_b = bracket_match.get(p) if bracket_match is not None else _skip_balanced_forward(text, p, "[", "]")
                if cl_b is None or cl_b < 0 or cl_b >= limit:
                    return out
                p = cl_b + 1
                continue
            mw = _IDENT_AT_RE.match(text, p)
            if mw and mw.group(0) in ("const", "volatile", "restrict", "__restrict", "__restrict__"):
                p = mw.end()
                continue
            break
        if p >= limit:
            break
        mw = _IDENT_AT_RE.match(text, p)
        if not mw:
            break
        v_name = mw.group(0)
        v_off = p
        if v_name not in _ISO_CPP20_KEYWORDS:
            out.append((v_off, v_name))
        p = mw.end()
        # Advance to next `,` or `;` at depth 0, skipping balanced `[]`, `()`, `{}`
        while p < limit:
            ch2 = text[p]
            if ch2 == ",":
                p += 1
                break
            if ch2 == ";":
                return out
            if ch2 == "[":
                cl_b = bracket_match.get(p) if bracket_match is not None else _skip_balanced_forward(text, p, "[", "]")
                if cl_b is None or cl_b < 0 or cl_b >= limit:
                    return out
                p = cl_b + 1
                continue
            if ch2 == "(":
                cl_p = paren_match.get(p) if paren_match is not None else _skip_balanced_forward(text, p, "(", ")")
                if cl_p is None or cl_p < 0 or cl_p >= limit:
                    return out
                p = cl_p + 1
                continue
            if ch2 == "{":
                cl_c = brace_match.get(p) if brace_match is not None else _skip_balanced_forward(text, p, "{", "}")
                if cl_c is None or cl_c < 0 or cl_c >= limit:
                    return out
                p = cl_c + 1
                continue
            if ch2 in (")", "}"):
                return out
            p += 1
    return out


def _norm_cond_expr(s: str) -> str:
    """Normalize a C++ condition expression for static constant-false/true checks."""
    left, right = 0, len(s)
    while left < right:
        if s[left].isspace():
            left += 1
        elif s[right - 1].isspace():
            right -= 1
        elif right - left >= 2 and s[left] == "(" and s[right - 1] == ")":
            left += 1
            right -= 1
        else:
            break
    return re.sub(r"\s+", "", s[left:right])


def _classify_offsets_statically_dead(
    ft: str,
    b_start: int,
    b_end: int,
    target_offsets: list[int],
) -> dict[int, bool]:
    """Single-pass iterative O(body_len) detector returning `{off: is_statically_dead}` for offsets in one function.

    Marks offsets as statically dead (`True`) ONLY when guaranteed unreachable: inside `if (false)`/`if (0)`/
    `while (false)`/`for (...; false; ...)`, inside `else` of `if (true)`/`if (1)`, after an unconditional
    `return`/`goto`/`break`/`continue`/`throw` before any label, inside an uninvoked lambda / local type `{ ... }`,
    or after short-circuited `false && ...` / `true || ...`. Runtime conditions like `if (x)` return `False`!
    """
    if not target_offsets:
        return {}
    sorted_targets = sorted(set(target_offsets))
    body_lo = b_start + 1
    body_hi = max(body_lo, b_end - 1)
    max_t = min(body_hi, sorted_targets[-1] + 1)

    brace_match: dict[int, int] = {}
    paren_match: dict[int, int] = {}
    b_stk: list[int] = []
    p_stk: list[int] = []
    for pos in range(b_start, b_end):
        ch_p = ft[pos]
        if ch_p == "{":
            b_stk.append(pos)
        elif ch_p == "}" and b_stk:
            brace_match[b_stk.pop()] = pos
        elif ch_p == "(":
            p_stk.append(pos)
        elif ch_p == ")" and p_stk:
            paren_match[p_stk.pop()] = pos

    results: dict[int, bool] = {}
    t_idx = 0
    n_t = len(sorted_targets)

    depth = 0
    dead_depths: set[int] = set()
    jump_dead_depths: set[int] = set()
    iso_depths: set[int] = set()
    pending_dead_stmt = False
    pending_else_dead_at_depth: dict[int, bool] = {}
    # Exact controlled-statement dead horizon (handles nested braceless `if (false) if (x) a(); else b();` in O(N)!)
    dead_until = -1
    stmt_end_memo_dead: dict[int, tuple[int, int, bool] | None] = {}
    dead_steps: list[int] = [0]
    max_dead_steps = max(200_000, (body_hi - body_lo) * 4 + 1024)
    sc_dead_paren = -1
    sc_dead_op = ""
    stmt_paren = 0
    lhs_floor = body_lo
    header_close = -1
    dead_header_body = False

    def _clear_sc_dead() -> None:
        nonlocal sc_dead_paren, sc_dead_op
        sc_dead_paren = -1
        sc_dead_op = ""

    def _apply_dead_sc_op(op_kind: str, op_pos: int) -> None:
        nonlocal sc_dead_paren, sc_dead_op
        # `||` has LOWER precedence than `&&`: `false && a || b` evaluates `(false && a) || b`, so `||` ENDS a `&&`
        # dead span at the same paren depth! Conversely `&&` binds tighter than `||`, so `true || a && b` stays dead.
        if op_kind == "||" and sc_dead_paren == stmt_paren and sc_dead_op == "&&":
            _clear_sc_dead()
        if sc_dead_paren >= 0:
            return
        lits = _SC_FALSE_LITS if op_kind == "&&" else _SC_TRUE_LITS
        if _lhs_is_const_literal(ft, op_pos, lits, op=op_kind, floor=lhs_floor):
            sc_dead_paren = stmt_paren
            sc_dead_op = op_kind

    def _mark_dead_controlled_stmt(start_p: int) -> None:
        nonlocal dead_until, pending_dead_stmt
        res_d = _scan_branch_stmt_end(
            ft, start_p, body_hi, body_hi, brace_match, paren_match, stmt_end_memo_dead, dead_steps, max_dead_steps
        )
        if res_d is not None:
            if res_d[1] > dead_until:
                dead_until = res_d[1]
        else:
            pending_dead_stmt = True

    def _is_dead_now(cur_pos: int) -> bool:
        return bool(
            dead_depths
            or jump_dead_depths
            or iso_depths
            or pending_dead_stmt
            or cur_pos <= dead_until
            or sc_dead_paren >= 0
        )

    i = body_lo
    while i < max_t and t_idx < n_t:
        while t_idx < n_t and sorted_targets[t_idx] <= i:
            results[sorted_targets[t_idx]] = _is_dead_now(sorted_targets[t_idx])
            t_idx += 1
        if t_idx >= n_t:
            break
        if i == header_close:
            _clear_sc_dead()
            stmt_paren = 0
            lhs_floor = i + 1
            if dead_header_body:
                _mark_dead_controlled_stmt(lhs_floor)
            header_close = -1
            i = lhs_floor
            continue
        in_header = i < header_close
        ch = ft[i]
        if ch.isspace():
            i += 1
            continue
        if ch == "{" and in_header:
            # A braced expression has its own scope. Keep the outer short-circuit state.
            close = min(brace_match.get(i, header_close), header_close - 1)
            while t_idx < n_t and sorted_targets[t_idx] <= close:
                results[sorted_targets[t_idx]] = _is_dead_now(sorted_targets[t_idx])
                t_idx += 1
            i = close + 1
            continue
        if ch == "{":
            if _is_lambda_body_brace(ft, i) or _is_local_type_brace(ft, i) or _is_requires_expr_brace(ft, i):
                depth += 1
                iso_depths.add(depth)
                i += 1
                continue
            depth += 1
            if pending_dead_stmt:
                dead_depths.add(depth)
                pending_dead_stmt = False
            _clear_sc_dead()
            stmt_paren = 0
            i += 1
            continue
        if ch == "}":
            dead_depths.discard(depth)
            jump_dead_depths.discard(depth)
            iso_depths.discard(depth)
            pending_else_dead_at_depth.pop(depth, None)
            depth = max(0, depth - 1)
            _clear_sc_dead()
            stmt_paren = 0
            i += 1
            continue
        if ch in "([":
            stmt_paren += 1
            i += 1
            continue
        if ch in ")]":
            if sc_dead_paren == stmt_paren:
                _clear_sc_dead()
            stmt_paren = max(0, stmt_paren - 1)
            i += 1
            continue
        if ch == ";":
            _clear_sc_dead()
            if not in_header:
                pending_dead_stmt = False
                stmt_paren = 0
            i += 1
            continue
        if ch in (",", "?"):
            if sc_dead_paren >= 0 and stmt_paren <= sc_dead_paren:
                _clear_sc_dead()
            i += 1
            continue
        if ch == ":":
            if i + 1 < max_t and ft[i + 1] == ":":
                i += 2
                continue
            if sc_dead_paren >= 0 and stmt_paren <= sc_dead_paren:
                _clear_sc_dead()
            i += 1
            continue
        if ch == "&" and i + 1 < max_t and ft[i + 1] == "&":
            _apply_dead_sc_op("&&", i)
            i += 2
            continue
        if ch == "|" and i + 1 < max_t and ft[i + 1] == "|":
            _apply_dead_sc_op("||", i)
            i += 2
            continue
        mw = _IDENT_AT_RE.match(ft, i)
        if mw:
            w = mw.group(0)
            alt_op = _ALT_SC_OPERATORS.get(w)
            if alt_op is not None:
                _apply_dead_sc_op(alt_op, i)
                i = mw.end()
                continue
            if in_header:
                i = mw.end()
                continue
            # Label restores reachability after a jump. With active short-circuit state, let ':' end the operand.
            nxt_p = mw.end()
            while nxt_p < body_hi and ft[nxt_p].isspace():
                nxt_p += 1
            if (
                sc_dead_paren < 0
                and w not in ("case", "default")
                and nxt_p < body_hi
                and ft[nxt_p] == ":"
                and ft[nxt_p : nxt_p + 2] != "::"
            ):
                jump_dead_depths.discard(depth)
                i = nxt_p + 1
                continue
            if w in ("case", "default"):
                jump_dead_depths.discard(depth)
                i = mw.end()
                continue
            if w in ("if", "while", "for", "switch"):
                p = mw.end()
                while p < body_hi and ft[p].isspace():
                    p += 1
                mc = _IDENT_AT_RE.match(ft, p) if w == "if" else None
                if mc and mc.group(0) == "constexpr":
                    p = mc.end()
                    while p < body_hi and ft[p].isspace():
                        p += 1
                cp = paren_match.get(p)
                if cp is not None and cp < body_hi:
                    dead_header_body = False
                    if w == "if":
                        cond_norm = _norm_cond_expr(ft[p + 1 : cp])
                        dead_header_body = cond_norm in _CONST_FALSE_CONDITIONS
                        pending_else_dead_at_depth[depth] = cond_norm in _CONST_TRUE_CONDITIONS
                    elif w == "while":
                        after_cp = cp + 1
                        while after_cp < body_hi and ft[after_cp].isspace():
                            after_cp += 1
                        dead_header_body = (
                            after_cp < body_hi
                            and ft[after_cp] != ";"
                            and _norm_cond_expr(ft[p + 1 : cp]) in _CONST_FALSE_CONDITIONS
                        )
                    elif w == "for":
                        for_parts = ft[p + 1 : cp].split(";")
                        dead_header_body = (
                            len(for_parts) == 3 and _norm_cond_expr(for_parts[1]) in _CONST_FALSE_CONDITIONS
                        )
                    # Use the ordinary expression scan for header events. Apply body reachability only at ')'.
                    header_close = cp
                    lhs_floor = p + 1
                    i = p if sorted_targets[t_idx] < cp else cp
                    continue
            elif w == "else":
                if pending_else_dead_at_depth.get(depth, False):
                    _mark_dead_controlled_stmt(mw.end())
                pending_else_dead_at_depth[depth] = False
                i = mw.end()
                continue
            elif w in ("return", "goto", "break", "continue") and not pending_dead_stmt and stmt_paren == 0:
                # Advance to end of this jump statement `;` (keeping targets inside `return expr;` live!)
                end_j = mw.end()
                while end_j < body_hi and ft[end_j] != ";":
                    if ft[end_j] == "(":
                        cp_j = paren_match.get(end_j)
                        if cp_j is None or cp_j >= body_hi:
                            break
                        end_j = cp_j + 1
                        continue
                    if ft[end_j] == "{":
                        cb_j = brace_match.get(end_j)
                        if cb_j is None or cb_j >= body_hi:
                            break
                        end_j = cb_j + 1
                        continue
                    end_j += 1
                while t_idx < n_t and sorted_targets[t_idx] <= end_j:
                    results[sorted_targets[t_idx]] = _is_dead_now(sorted_targets[t_idx])
                    t_idx += 1
                jump_dead_depths.add(depth)
                i = end_j + 1
                continue
            i = mw.end()
            continue
        i += 1

    while t_idx < n_t:
        results[sorted_targets[t_idx]] = _is_dead_now(sorted_targets[t_idx])
        t_idx += 1
    return results


def _scan_branch_stmt_end(
    ft: str,
    start_pos: int,
    limit: int,
    body_hi: int,
    brace_match_fn: dict[int, int],
    paren_match_fn: dict[int, int],
    stmt_end_memo: dict[int, tuple[int, int, bool] | None],
    step_counter: list[int],
    max_steps: int,
) -> tuple[int, int, bool] | None:
    """Single shared iterative, memoized, step-budgeted C++ statement-end scanner for branch parsing and evaluation."""
    p = start_pos
    while p < limit and ft[p].isspace():
        p += 1
    if p >= limit:
        return None
    st_start = p
    if st_start in stmt_end_memo:
        cached_st = stmt_end_memo[st_start]
        if cached_st is None or cached_st[1] >= limit:
            return None
        return cached_st
    if ft[p] == "{":
        cl = brace_match_fn.get(p)
        res_blk = (st_start, cl, True) if (cl is not None and cl < limit) else None
        if limit == body_hi:
            stmt_end_memo[st_start] = res_blk
        return res_blk

    # Work stack items: ("stmt", 0) | ("maybe_else", 0) | ("do_while", 0) | ("maybe_catch", 0) | ("record", frame_start)
    work: list[tuple[str, int]] = [("stmt", 0)]
    cur = p
    last_end = p
    while work:
        step_counter[0] += 1
        if step_counter[0] > max_steps:
            return None
        act, frame_arg = work.pop()
        if act == "record":
            if last_end < body_hi:
                stmt_end_memo[frame_arg] = (frame_arg, last_end, False)
            continue
        while cur < limit and ft[cur].isspace():
            cur += 1
        if act == "maybe_else":
            mw = _IDENT_AT_RE.match(ft, cur)
            if mw and mw.group(0) == "else":
                cur = mw.end()
                work.append(("stmt", 0))
            continue
        if act == "do_while":
            mw = _IDENT_AT_RE.match(ft, cur)
            if not mw or mw.group(0) != "while":
                return None
            cur = mw.end()
            while cur < limit and ft[cur].isspace():
                cur += 1
            if cur >= limit or ft[cur] != "(":
                return None
            cp = paren_match_fn.get(cur)
            if cp is None or cp >= limit:
                return None
            cur = cp + 1
            while cur < limit and ft[cur].isspace():
                cur += 1
            if cur < limit and ft[cur] == ";":
                last_end = cur
                cur += 1
                continue
            return None
        if act == "maybe_catch":
            mw = _IDENT_AT_RE.match(ft, cur)
            if mw and mw.group(0) == "catch":
                cur = mw.end()
                while cur < limit and ft[cur].isspace():
                    cur += 1
                if cur >= limit or ft[cur] != "(":
                    return None
                cp = paren_match_fn.get(cur)
                if cp is None or cp >= limit:
                    return None
                cur = cp + 1
                while cur < limit and ft[cur].isspace():
                    cur += 1
                if cur >= limit or ft[cur] != "{":
                    return None
                cb = brace_match_fn.get(cur)
                if cb is None or cb >= limit:
                    return None
                last_end = cb
                cur = cb + 1
                work.append(("maybe_catch", 0))
            continue
        # act == "stmt"
        if cur >= limit:
            return None
        if cur in stmt_end_memo:
            cached_in = stmt_end_memo[cur]
            if cached_in is None or cached_in[1] >= limit:
                return None
            last_end = cached_in[1]
            cur = last_end + 1
            continue
        if ft[cur] == "{":
            cb = brace_match_fn.get(cur)
            if cb is None or cb >= limit:
                return None
            if cb < body_hi:
                stmt_end_memo[cur] = (cur, cb, True)
            last_end = cb
            cur = cb + 1
            continue
        frame_start = cur
        mw = _IDENT_AT_RE.match(ft, cur)
        w = mw.group(0) if mw else ""
        if w == "if":
            cur = mw.end()  # type: ignore[union-attr]
            while cur < limit and ft[cur].isspace():
                cur += 1
            mc = _IDENT_AT_RE.match(ft, cur)
            if mc and mc.group(0) == "constexpr":
                cur = mc.end()
                while cur < limit and ft[cur].isspace():
                    cur += 1
            if cur >= limit or ft[cur] != "(":
                return None
            cp = paren_match_fn.get(cur)
            if cp is None or cp >= limit:
                return None
            cur = cp + 1
            work.append(("record", frame_start))
            work.append(("maybe_else", 0))
            work.append(("stmt", 0))
            continue
        if w in ("for", "while", "switch"):
            cur = mw.end()  # type: ignore[union-attr]
            while cur < limit and ft[cur].isspace():
                cur += 1
            if cur >= limit or ft[cur] != "(":
                return None
            cp = paren_match_fn.get(cur)
            if cp is None or cp >= limit:
                return None
            cur = cp + 1
            work.append(("record", frame_start))
            work.append(("stmt", 0))
            continue
        if w == "do":
            cur = mw.end()  # type: ignore[union-attr]
            work.append(("record", frame_start))
            work.append(("do_while", 0))
            work.append(("stmt", 0))
            continue
        if w == "try":
            cur = mw.end()  # type: ignore[union-attr]
            work.append(("record", frame_start))
            work.append(("maybe_catch", 0))
            work.append(("stmt", 0))
            continue
        # Ordinary simple statement up to `;` at paren/brace depth 0
        scan_start_cur = cur
        while cur < limit:
            ch_s = ft[cur]
            if ch_s == "(":
                cp = paren_match_fn.get(cur)
                if cp is None or cp >= limit:
                    return None
                cur = cp + 1
                continue
            if ch_s == "{":
                cb = brace_match_fn.get(cur)
                if cb is None or cb >= limit:
                    return None
                cur = cb + 1
                continue
            if ch_s == ";":
                last_end = cur
                cur += 1
                break
            if ch_s == "}":
                return None
            cur += 1
        else:
            return None
        step_counter[0] += max(1, cur - scan_start_cur)
        if step_counter[0] > max_steps:
            return None
        if last_end < body_hi:
            stmt_end_memo[frame_start] = (frame_start, last_end, False)
    res_st = (st_start, last_end, False)
    if last_end < body_hi:
        stmt_end_memo[st_start] = res_st
    return res_st


def _parse_branch_structure_for_span(
    ft: str,
    b_start: int,
    b_end: int,
) -> tuple[
    dict[int, int],
    dict[int, int],
    dict[int, tuple[int, int, bool] | None],
    list[tuple[int, int, list[tuple[int, int, bool]]]],
    list[int],
] | None:
    """Parse balanced delimiters and complete `if / else if / ... / else` chains inside one function span ONCE,
    strictly iterative (zero Python recursion) and O(N) via bottom-up descending `if` scan + memoized statement ends
    + shared inner/outer step budget."""
    body_lo = b_start + 1
    body_hi = max(body_lo, b_end - 1)
    if "else" not in ft[body_lo:body_hi]:
        return None

    brace_match_fn: dict[int, int] = {}
    paren_match_fn: dict[int, int] = {}
    b_stk: list[int] = []
    p_stk: list[int] = []
    for pos in range(b_start, b_end):
        ch_p = ft[pos]
        if ch_p == "{":
            b_stk.append(pos)
        elif ch_p == "}" and b_stk:
            brace_match_fn[b_stk.pop()] = pos
        elif ch_p == "(":
            p_stk.append(pos)
        elif ch_p == ")" and p_stk:
            paren_match_fn[p_stk.pop()] = pos

    stmt_end_memo: dict[int, tuple[int, int, bool] | None] = {}
    branch_steps: list[int] = [0]
    max_branch_steps = max(200_000, (body_hi - body_lo) * 4 + 1024)

    # Bottom-up descending `if_start` scan so inner `if` statements memoize BEFORE outer `if` statements (true O(N)
    # even on 2,000-deep braceless nested `if (a) if (a) ...`!), preserving exact C++ dangling-`else` binding!
    if_starts = [body_lo + m_if.start() for m_if in re.finditer(r"\bif\b", ft[body_lo:body_hi])]
    chains: list[tuple[int, int, list[tuple[int, int, bool]]]] = []
    for if_start in reversed(if_starts):
        if branch_steps[0] > max_branch_steps:
            break
        branch_steps[0] += 1
        prev_w, _ = _read_word_backward(ft, if_start - 1)
        if prev_w == "else":
            continue
        cur = if_start
        arms: list[tuple[int, int, bool]] = []
        closed_with_else = False
        merge_end = -1
        last_arm_end = -1
        chain_ok = True
        while cur < body_hi:
            branch_steps[0] += 1
            if branch_steps[0] > max_branch_steps:
                chain_ok = False
                break
            mw = _IDENT_AT_RE.match(ft, cur)
            if not mw or mw.group(0) != "if":
                chain_ok = False
                break
            cur = mw.end()
            while cur < body_hi and ft[cur].isspace():
                cur += 1
            mc = _IDENT_AT_RE.match(ft, cur)
            if mc and mc.group(0) == "constexpr":
                cur = mc.end()
                while cur < body_hi and ft[cur].isspace():
                    cur += 1
            if cur >= body_hi or ft[cur] != "(":
                chain_ok = False
                break
            cp = paren_match_fn.get(cur)
            if cp is None or cp >= body_hi:
                chain_ok = False
                break
            if _CPP_EXCEPTION_KW_RE.search(ft, cur + 1, cp):
                chain_ok = False
                break
            then_arm = _scan_branch_stmt_end(
                ft, cp + 1, body_hi, body_hi, brace_match_fn, paren_match_fn, stmt_end_memo, branch_steps, max_branch_steps
            )
            if then_arm is None:
                chain_ok = False
                break
            arms.append(then_arm)
            last_arm_end = then_arm[1]
            nxt = then_arm[1] + 1
            while nxt < body_hi and ft[nxt].isspace():
                nxt += 1
            me = _IDENT_AT_RE.match(ft, nxt)
            if not me or me.group(0) != "else":
                break
            after_else = me.end()
            while after_else < body_hi and ft[after_else].isspace():
                after_else += 1
            mn = _IDENT_AT_RE.match(ft, after_else)
            if mn and mn.group(0) == "if":
                cur = after_else
                continue
            else_arm = _scan_branch_stmt_end(
                ft, after_else, body_hi, body_hi, brace_match_fn, paren_match_fn, stmt_end_memo, branch_steps, max_branch_steps
            )
            if else_arm is None:
                chain_ok = False
                break
            arms.append(else_arm)
            merge_end = else_arm[1]
            last_arm_end = merge_end
            closed_with_else = True
            break
        if chain_ok and last_arm_end > if_start:
            stmt_end_memo[if_start] = (if_start, last_arm_end, False)
            if closed_with_else and len(arms) >= 2 and merge_end > if_start:
                chains.append((if_start, merge_end, arms))
        elif branch_steps[0] <= max_branch_steps:
            stmt_end_memo[if_start] = None

    if not chains:
        return None
    early_exit_offs = [body_lo + m_ex.start() for m_ex in _EARLY_EXIT_KW_RE.finditer(ft[body_lo:body_hi])]
    return brace_match_fn, paren_match_fn, stmt_end_memo, chains, early_exit_offs


def _find_convergent_branch_merges_for_span(
    ft: str,
    b_start: int,
    b_end: int,
    parsed: tuple[
        dict[int, int],
        dict[int, int],
        dict[int, tuple[int, int, bool] | None],
        list[tuple[int, int, list[tuple[int, int, bool]]]],
        list[int],
    ],
    stop_offs: set[int] | frozenset[int],
    start_offs: list[int] | tuple[int, ...],
    *,
    include_nested: bool = False,
) -> list[tuple[int, int]]:
    """Return outermost `(if_start, merge_end)` pairs of exhaustive `if / else if / ... / else` chains where
    EVERY branch unconditionally executes a stop in `stop_offs` (including inside plain `{ ... }` compound blocks,
    strictly rejecting uninvoked lambdas with 1+ stops, early exits, labels, and any direct or helper-mediated
    Wi-Fi restart in `start_offs`). Zero Python recursion; strictly O(N)."""
    if not stop_offs:
        return []
    brace_match_fn, paren_match_fn, stmt_end_memo, chains, early_exit_offs = parsed
    body_lo = b_start + 1
    body_hi = max(body_lo, b_end - 1)
    sorted_stops_fn = sorted(stop_offs)
    convergent_chain_by_start: dict[int, int] = {}
    eval_steps: list[int] = [0]
    max_eval_steps = max(200_000, (body_hi - body_lo) * 4 + 1024)

    def _has_start_after(cut_off: int, limit_off: int) -> bool:
        if not start_offs:
            return False
        idx_st = bisect.bisect_right(start_offs, cut_off)
        return idx_st < len(start_offs) and start_offs[idx_st] < limit_off

    def _has_early_exit_before(lo: int, hi: int) -> bool:
        if lo >= hi or not early_exit_offs:
            return False
        idx_ex = bisect.bisect_left(early_exit_offs, lo)
        return idx_ex < len(early_exit_offs) and early_exit_offs[idx_ex] < hi

    def _stmt_direct_stop_off(st_lo: int, st_hi: int) -> int | None:
        mw0 = _IDENT_AT_RE.match(ft, st_lo)
        if mw0 and mw0.group(0) in _BRANCH_CTRL_STMT_KWS:
            return None
        idx_s = bisect.bisect_left(sorted_stops_fn, st_lo)
        if idx_s >= len(sorted_stops_fn) or sorted_stops_fn[idx_s] >= st_hi:
            return None
        # Accept only stops inside `[st_lo, st_hi)` at brace-depth 0 (NEVER inside lambdas / nested `{ ... }`, even
        # when 2+ stops share the same lambda body!) and with no `&&`, `||`, or `?` before them at brace-depth 0.
        cur_d = st_lo
        saw_short_circuit = False
        best_off: int | None = None
        while idx_s < len(sorted_stops_fn) and sorted_stops_fn[idx_s] < st_hi:
            s_off = sorted_stops_fn[idx_s]
            idx_s += 1
            if s_off < cur_d:
                # Already skipped past an enclosing `{ ... }` (e.g. second+ stop inside the same uninvoked lambda)!
                continue
            while cur_d < s_off:
                ch_d = ft[cur_d]
                if ch_d == "{":
                    cb = brace_match_fn.get(cur_d)
                    if cb is None or cb >= st_hi:
                        return best_off
                    if cur_d < s_off <= cb:
                        cur_d = cb + 1
                        s_off = -1
                        break
                    cur_d = cb + 1
                    continue
                if (
                    ch_d == "?"
                    or (ch_d == "&" and cur_d + 1 < s_off and ft[cur_d + 1] == "&")
                    or (ch_d == "|" and cur_d + 1 < s_off and ft[cur_d + 1] == "|")
                ):
                    saw_short_circuit = True
                    break
                if ch_d in ("a", "o") and (cur_d == st_lo or not (ft[cur_d - 1].isalnum() or ft[cur_d - 1] == "_")):
                    mw_sc = _ALT_SC_KW_RE.match(ft, cur_d)
                    if mw_sc and mw_sc.end() <= s_off:
                        saw_short_circuit = True
                        break
                cur_d += 1
            if saw_short_circuit:
                break
            if s_off >= 0:
                best_off = s_off
        return best_off

    def _arm_guarantees_stop(arm_start: int, arm_end: int, is_block: bool) -> bool:
        if not is_block:
            if convergent_chain_by_start.get(arm_start) == arm_end:
                return not _has_start_after(arm_end, arm_end + 1)
            s_off = _stmt_direct_stop_off(arm_start, arm_end + 1)
            return (
                s_off is not None
                and not _has_early_exit_before(arm_start, s_off)
                and not _has_start_after(s_off, arm_end + 1)
            )
        # Iterative block walk (zero Python recursion!): flatten plain unconditional `{ ... }` compound blocks in
        # exact sequential execution order while preserving labels, early exits, nested convergent chains, and restarts!
        blk_stack: list[tuple[int, int]] = [(arm_start + 1, arm_end)]
        last_stop: int | None = None
        while blk_stack:
            eval_steps[0] += 1
            if eval_steps[0] > max_eval_steps:
                return False
            p, cur_end = blk_stack.pop()
            while p < cur_end:
                eval_steps[0] += 1
                if eval_steps[0] > max_eval_steps:
                    return False
                while p < cur_end and (ft[p].isspace() or ft[p] == ";"):
                    p += 1
                if p >= cur_end:
                    break
                # Label inside branch (`lbl:`) could be a `goto` target bypassing earlier stops -> reset!
                ml = _IDENT_AT_RE.match(ft, p)
                if ml and ml.group(0) not in ("case", "default"):
                    after_l = ml.end()
                    while after_l < cur_end and ft[after_l].isspace():
                        after_l += 1
                    if after_l < cur_end and ft[after_l] == ":" and ft[after_l : after_l + 2] != "::":
                        last_stop = None
                        p = after_l + 1
                        continue
                if p in convergent_chain_by_start:
                    c_end = convergent_chain_by_start[p]
                    if c_end < cur_end:
                        if not _has_early_exit_before(arm_start + 1, p):
                            last_stop = c_end
                        p = c_end + 1
                        continue
                st = _scan_branch_stmt_end(
                    ft, p, cur_end, body_hi, brace_match_fn, paren_match_fn, stmt_end_memo, eval_steps, max_eval_steps
                )
                if st is None:
                    return False
                st_lo, st_hi, st_is_blk = st
                if st_is_blk:
                    # Plain unconditional compound block `{ ... }`: push remaining outer tail first, then descend
                    # into inner block so statements evaluate in exact lexical execution order.
                    if st_hi + 1 < cur_end:
                        blk_stack.append((st_hi + 1, cur_end))
                    blk_stack.append((st_lo + 1, st_hi))
                    break
                s_off = _stmt_direct_stop_off(st_lo, st_hi + 1)
                if s_off is not None and not _has_early_exit_before(arm_start + 1, s_off):
                    last_stop = s_off
                p = st_hi + 1
        return last_stop is not None and not _has_start_after(last_stop, arm_end)

    candidate_merges: list[tuple[int, int]] = []
    # `chains` is already strictly descending by `if_start` (inner chains finish before outer chains!)
    for if_start, merge_end, arms in chains:
        if eval_steps[0] > max_eval_steps:
            break
        if all(_arm_guarantees_stop(a_s, a_e, a_blk) for a_s, a_e, a_blk in arms):
            convergent_chain_by_start[if_start] = merge_end
            candidate_merges.append((if_start, merge_end))

    if not candidate_merges:
        return []
    candidate_merges.sort(key=lambda item: (item[0], -item[1]))
    if include_nested:
        return candidate_merges
    outermost_merges: list[tuple[int, int]] = []
    max_cover_end = -1
    for if_s, m_e in candidate_merges:
        if if_s > max_cover_end:
            outermost_merges.append((if_s, m_e))
            max_cover_end = m_e
    return outermost_merges


def _lca_scope_len(sc_a: tuple[str, ...], sc_b: tuple[str, ...]) -> int:
    """Return length of the nearest common enclosing namespace prefix of `sc_a` and `sc_b` (`[namespace.udir]`)."""
    n_c = min(len(sc_a), len(sc_b))
    i_c = 0
    while i_c < n_c and sc_a[i_c] == sc_b[i_c]:
        i_c += 1
    return i_c


def _extract_local_tag_spans_and_methods(
    ft: str,
    path: str,
    outer_b_start: int,
    outer_b_end: int,
    outer_def_id: int,
    outer_enclosing_path: tuple[str, ...],
    next_synth_id_box: list[int],
) -> tuple[
    list[tuple[int, int, str, str, bool]],
    list[tuple[int, int, str, int, str, tuple[str, ...], str, str]],
    list[tuple[int, int]],
    list[tuple[int, int]],
    list[tuple[int, int, str, tuple[str, bool, tuple[str, ...]]]],
]:
    """Extract function-local `struct`/`class`/`union` declarations, inline methods, AND trailing variable/typedef
    declarators (e.g. `struct Radio { void stop() { ... } } radio;` and `struct { ... } radio;`). Iterative, O(body_len)."""
    body_lo = outer_b_start + 1
    body_hi = max(body_lo, outer_b_end - 1)
    body_slice = ft[body_lo:body_hi]
    if "struct" not in body_slice and "class" not in body_slice and "union" not in body_slice:
        return [], [], [], [], []

    block_pos, block_spans, brace_match_local = _build_nested_span_index(
        ft, outer_b_start, outer_b_end, "{", "}", strict_inside=False
    )
    default_blk = (outer_b_start, max(outer_b_start, outer_b_end - 1))
    local_tag_bindings: list[tuple[int, int, str, str, bool]] = []
    local_method_records: list[tuple[int, int, str, int, str, tuple[str, ...], str, str]] = []
    body_skip_spans: list[tuple[int, int]] = []
    degraded_local_spans: list[tuple[int, int]] = []
    local_tag_var_decls: list[tuple[int, int, str, tuple[str, bool, tuple[str, ...]]]] = []

    skip_until = body_lo
    for m in _LOCAL_TAG_HDR_RE.finditer(body_slice):
        t_off = body_lo + m.start()
        if t_off < skip_until:
            continue
        p = body_lo + m.end()
        while p < body_hi and ft[p].isspace():
            p += 1
        # Optional tag name (supports BOTH named `struct Radio { ... } radio;` and anonymous `struct { ... } radio;`!)
        lt_name = ""
        mn = _IDENT_AT_RE.match(ft, p)
        if mn and mn.group(0) not in _ISO_CPP20_KEYWORDS:
            lt_name = mn.group(0)
            p = mn.end()
            while p < body_hi and ft[p].isspace():
                p += 1
            mf = _IDENT_AT_RE.match(ft, p)
            if mf and mf.group(0) == "final":
                p = mf.end()
                while p < body_hi and ft[p].isspace():
                    p += 1
            if p < body_hi and ft[p] == ":" and ft[p : p + 2] != "::":
                p += 1
                while p < body_hi and ft[p] not in ("{", ";", ")"):
                    if ft[p] == "<":
                        gt = _skip_template_angle_forward(ft, p)
                        if gt < 0 or gt >= body_hi:
                            p = body_hi
                            break
                        p = gt + 1
                        continue
                    p += 1
        if p >= body_hi or ft[p] not in ("{", ";"):
            # Elaborated type specifier (`struct Radio r;`) — not a local type definition or forward declaration
            continue
        if not lt_name and ft[p] != "{":
            continue
        _blk_s, blk_e = _lookup_nested_span(t_off, block_pos, block_spans) or default_blk
        eff_name = lt_name or f"<anon_tag_{t_off}>"
        tag_qual = f"<local_tag:{path}:{outer_def_id}:{t_off}>::{eff_name}"
        if lt_name:
            local_tag_bindings.append((t_off, blk_e + 1, lt_name, tag_qual, True))
        if ft[p] == "{":
            tag_open = p
            tag_close = brace_match_local.get(tag_open)
            if tag_close is None or tag_close >= body_hi:
                degraded_local_spans.append((tag_open, body_hi))
                break
            body_skip_spans.append((tag_open, tag_close + 1))
            skip_until = tag_close + 1
            # Bind trailing declarators immediately following `}` (`struct Radio { ... } radio;` or `typedef struct ... Alias;`)
            prev_kw, _ = _read_word_backward(ft, t_off - 1)
            trailing_decls = _extract_trailing_tag_declarators(ft, tag_close, body_hi, brace_match=brace_match_local)
            for v_off, v_name in trailing_decls:
                if prev_kw == "typedef":
                    local_tag_bindings.append((v_off, blk_e + 1, v_name, tag_qual, True))
                else:
                    local_tag_var_decls.append((v_off, blk_e + 1, v_name, (tag_qual, True, ())))
            m_spans, m_qual_by_id = _index_function_spans_detailed(ft[tag_open + 1 : tag_close])
            for rel_s, rel_e, m_kind, m_sub_id in m_spans:
                abs_s = tag_open + 1 + rel_s
                abs_e = tag_open + 1 + rel_e
                if m_kind == "degraded" or m_sub_id <= 0:
                    degraded_local_spans.append((abs_s, abs_e))
                    continue
                m_qual, _m_encl = m_qual_by_id.get(m_sub_id, ("", ()))
                if not m_qual:
                    continue
                m_def_id = next_synth_id_box[0]
                next_synth_id_box[0] += 1
                full_m_qual = f"{tag_qual}::{m_qual}"
                m_short = m_qual.rsplit("::", 1)[-1]
                local_method_records.append(
                    (abs_s, abs_e, f"func:{m_short}", m_def_id, full_m_qual, outer_enclosing_path, eff_name, tag_qual)
                )
    return local_tag_bindings, local_method_records, body_skip_spans, degraded_local_spans, local_tag_var_decls


_WifiBlockIndex = tuple[
    list[int], list[tuple[int, int] | None], dict[int, int], dict[int, int], dict[int, int], set[int]
]


def _make_wifi_block_index(
    text: str,
    body_start: int,
    body_end: int,
    block_positions: list[int],
    block_spans: list[tuple[int, int] | None],
    brace_match: dict[int, int],
    paren_match: dict[int, int],
) -> _WifiBlockIndex:
    paren_open_by_close = {close: open_ for open_, close in paren_match.items()}
    exception_blocks: set[int] = set()
    if _CPP_EXCEPTION_KW_RE.search(text, body_start, body_end):
        exception_end = body_start
        for pos in range(body_start + 1, body_end):
            if pos not in brace_match:
                continue
            if pos >= exception_end and _is_try_or_catch_block_header(text, pos, paren_open_by_close):
                exception_end = brace_match[pos]
            if pos < exception_end:
                exception_blocks.add(pos)
    return block_positions, block_spans, brace_match, paren_match, paren_open_by_close, exception_blocks


def _is_stop_cancelled_in_same_block(
    ft_s: str,
    fn_b_start: int,
    abs_off: int,
    start_offs: set[int],
    blk_info: _WifiBlockIndex | None,
    *,
    precomputed_spans: list[tuple[int, int, str, int]] | None = None,
    env_cache: dict[int, Any] | None = None,
    convergent_start_merges: list[tuple[int, int]] | None = None,
) -> bool:
    """Return True iff `abs_off` lies inside a nested `{ ... }` block (or nested inside one) and an unconditional
    Wi-Fi start (direct, helper, `if (true)`, or exhaustive convergent `if/else` all-arms restart) executes strictly
    after `abs_off` in the same or an enclosing non-root block."""
    if not start_offs or blk_info is None:
        return False
    b_pos, b_spans, b_match, p_match, p_close_to_open, exception_blocks = blk_info
    blk = _lookup_nested_span(abs_off, b_pos, b_spans)
    if blk is not None and blk[0] in exception_blocks:
        return False
    cur_after = abs_off
    while blk is not None and blk[0] > fn_b_start:
        blk_s, blk_e = blk
        scan_start = cur_after
        min_seq_off = cur_after
        if cur_after == abs_off:
            # Find the earliest offset `min_seq_off` strictly guaranteed to be sequenced AFTER `abs_off` in C++:
            # - A statement boundary `;` (or `{}` closing a control header `if (esp_wifi_stop() == 0) { ... }`) ALWAYS sequences.
            # - A comma `,` sequences ONLY when it is a comma OPERATOR (not a function-call argument separator like
            #   `logValues(flag ? esp_wifi_stop() : 0, esp_wifi_start())`, where C++ leaves argument evaluation unsequenced!).
            # - Same-statement binary operators (`stop() + start()`) and ternary false arms (`flag ? stop() : start()`)
            #   are NOT sequenced after `abs_off`!
            def _is_call_open_paren(op_pos: int) -> bool:
                kp = op_pos - 1
                while kp > blk_s and ft_s[kp].isspace():
                    kp -= 1
                if kp <= blk_s:
                    return False
                ch_kp = ft_s[kp]
                if ch_kp in (")", "]", ">"):
                    return True
                if ch_kp.isalnum() or ch_kp == "_":
                    w_kp, _ = _read_word_backward(ft_s, kp)
                    if w_kp and w_kp not in _LAMBDA_INTRO_PREV_KEYWORDS and w_kp not in (
                        "if",
                        "while",
                        "for",
                        "switch",
                        "catch",
                        "constexpr",
                        "sizeof",
                        "alignof",
                        "decltype",
                    ):
                        return True
                return False

            # Pre-collect all enclosing `(...)` around `abs_off` inside `(blk_s, blk_e)` (innermost first)
            encl_parens: list[tuple[int, int]] = []
            for op_p, cl_p in p_match.items():
                if blk_s < op_p < abs_off < cl_p < blk_e:
                    encl_parens.append((op_p, cl_p))
            encl_parens.sort(key=lambda pair: -pair[0])

            # Count unmatched `?` preceding `abs_off` at each enclosing paren level (plus statement depth 0) using a
            # statement-bounded FORWARD scan so leading label/case colons (`retry: flag ? ...`, `case 1: flag ? ...`)
            # NEVER subtract from a subsequent `?`, and an unparenthesized comma inside a ternary true-arm NEVER
            # sequences across the matching `:` into the mutually-exclusive false-arm!
            def _count_unmatched_q_before(lo_b: int, hi_b: int) -> int:
                # Locate current statement start backward within `[lo_b, hi_b)` to stay O(stmt_len).
                stmt_lo = hi_b
                pos_b = hi_b - 1
                while pos_b >= lo_b:
                    ch_b = ft_s[pos_b]
                    if ch_b in (";", "{", "}", "("):
                        break
                    if ch_b == ")":
                        op_b = p_close_to_open.get(pos_b, -1)
                        if op_b < lo_b:
                            break
                        stmt_lo = op_b
                        pos_b = op_b - 1
                        continue
                    stmt_lo = pos_b
                    pos_b -= 1
                q_cnt = 0
                pos_f = stmt_lo
                while pos_f < hi_b:
                    ch_f = ft_s[pos_f]
                    if ch_f == "(":
                        cp_f = p_match.get(pos_f)
                        pos_f = (cp_f + 1) if (cp_f is not None and cp_f < hi_b) else (pos_f + 1)
                        continue
                    if ch_f == "{":
                        cb_f = b_match.get(pos_f)
                        pos_f = (cb_f + 1) if (cb_f is not None and cb_f < hi_b) else (pos_f + 1)
                        continue
                    if ch_f == "?":
                        q_cnt += 1
                    elif ch_f == ":":
                        if pos_f + 1 < hi_b and ft_s[pos_f + 1] == ":":
                            pos_f += 2
                            continue
                        if q_cnt > 0:
                            q_cnt -= 1
                    pos_f += 1
                return q_cnt

            encl_q_before: list[int] = []
            prev_hi_q = abs_off
            for op_p, _cl_p in encl_parens:
                encl_q_before.append(_count_unmatched_q_before(op_p + 1, prev_hi_q))
                prev_hi_q = op_p
            stmt_q_before = _count_unmatched_q_before(blk_s + 1, prev_hi_q)

            p_sc = cur_after
            encl_idx = 0
            q_nested = 0
            cur_open_q = encl_q_before[0] if encl_q_before else stmt_q_before
            allowed_in_stmt: list[tuple[int, int]] = []
            found_seq = False
            while p_sc < blk_e:
                ch_sc = ft_s[p_sc]
                if ch_sc == ";":
                    min_seq_off = p_sc
                    found_seq = True
                    break
                if ch_sc == "{":
                    cb_sc = b_match.get(p_sc)
                    if cb_sc is None or cb_sc >= blk_e:
                        break
                    p_sc = cb_sc + 1
                    continue
                if ch_sc == "(":
                    cp_sc = p_match.get(p_sc)
                    if cp_sc is None or cp_sc >= blk_e:
                        break
                    p_sc = cp_sc + 1
                    continue
                if ch_sc == ")":
                    op_hdr = p_close_to_open.get(p_sc, -1)
                    # Advance enclosing-paren cursor past this closed `(...)` and restore outer ternary-arm depth!
                    while encl_idx < len(encl_parens) and encl_parens[encl_idx][1] <= p_sc:
                        encl_idx += 1
                    cur_open_q = encl_q_before[encl_idx] if encl_idx < len(encl_q_before) else stmt_q_before
                    q_nested = 0
                    if op_hdr > blk_s:
                        kh = op_hdr - 1
                        while kh > blk_s and ft_s[kh].isspace():
                            kh -= 1
                        kw_h, kw_prev = _read_word_backward(ft_s, kh)
                        if kw_h == "constexpr":
                            kh2 = kw_prev
                            while kh2 > blk_s and ft_s[kh2].isspace():
                                kh2 -= 1
                            kw_h, kw_prev = _read_word_backward(ft_s, kh2)
                        if kw_h in ("if", "while", "for", "switch"):
                            scan_start = kw_prev + 1
                            min_seq_off = p_sc
                            found_seq = True
                            break
                    p_sc += 1
                    continue
                if ch_sc == "?":
                    q_nested += 1
                    p_sc += 1
                    continue
                if ch_sc == ":":
                    if p_sc + 1 < blk_e and ft_s[p_sc + 1] == ":":
                        p_sc += 2
                        continue
                    if q_nested > 0:
                        q_nested -= 1
                        p_sc += 1
                        continue
                    if cur_open_q > 0:
                        cur_open_q -= 1
                    # Bare `:` at `q_nested == 0` starts the mutually-exclusive false arm of an enclosing ternary;
                    # skip to its end (`;`, unmatched `)`, or top-level `,`) so nothing inside the false arm can cancel!
                    p_sc += 1
                    while p_sc < blk_e and ft_s[p_sc] not in (";", ")", ","):
                        if ft_s[p_sc] == "(":
                            cp2 = p_match.get(p_sc)
                            p_sc = (cp2 + 1) if (cp2 is not None and cp2 < blk_e) else (p_sc + 1)
                            continue
                        if ft_s[p_sc] == "{":
                            cb2 = b_match.get(p_sc)
                            p_sc = (cb2 + 1) if (cb2 is not None and cb2 < blk_e) else (p_sc + 1)
                            continue
                        p_sc += 1
                    continue
                if ch_sc == ",":
                    if cur_open_q > 0:
                        # Comma inside the true-arm of an enclosing ternary (`flag ? stop(), delay(1), 0 : start();`):
                        # sequences ONLY up to the matching `:` of this ternary (never into the false-arm after `:`)!
                        t_scan = p_sc + 1
                        t_qn = q_nested
                        while t_scan < blk_e and ft_s[t_scan] not in (";", ")"):
                            c_t = ft_s[t_scan]
                            if c_t == "(":
                                cp3 = p_match.get(t_scan)
                                t_scan = (cp3 + 1) if (cp3 is not None and cp3 < blk_e) else (t_scan + 1)
                                continue
                            if c_t == "{":
                                cb3 = b_match.get(t_scan)
                                t_scan = (cb3 + 1) if (cb3 is not None and cb3 < blk_e) else (t_scan + 1)
                                continue
                            if c_t == "?":
                                t_qn += 1
                            elif c_t == ":":
                                if t_scan + 1 < blk_e and ft_s[t_scan + 1] == ":":
                                    t_scan += 2
                                    continue
                                if t_qn > 0:
                                    t_qn -= 1
                                else:
                                    break
                            t_scan += 1
                        allowed_in_stmt.append((p_sc, t_scan))
                        p_sc = t_scan
                        continue
                    # Check whether this `,` belongs to a function-call argument list or is a sequenced comma operator!
                    cur_encl_op = encl_parens[encl_idx][0] if encl_idx < len(encl_parens) else -1
                    if cur_encl_op > blk_s and _is_call_open_paren(cur_encl_op):
                        # Function-call argument separator -> remaining arguments in this call are UNSEQUENCED!
                        call_cl = encl_parens[encl_idx][1]
                        encl_idx += 1
                        cur_open_q = encl_q_before[encl_idx] if encl_idx < len(encl_q_before) else stmt_q_before
                        q_nested = 0
                        p_sc = call_cl + 1
                        continue
                    if encl_idx < len(encl_parens):
                        # Sequenced comma inside an enclosing grouping `(...)`: sequences ONLY up to that `)`!
                        grp_cl = encl_parens[encl_idx][1]
                        allowed_in_stmt.append((p_sc, grp_cl))
                        p_sc = grp_cl
                        continue
                    # Statement-level sequenced comma operator at depth 0!
                    min_seq_off = p_sc
                    found_seq = True
                    break
                p_sc += 1
            if not found_seq:
                min_seq_off = blk_e

            cands = sorted(
                o
                for o in start_offs
                if cur_after < o < blk_e
                and (o > min_seq_off or any(a_lo < o < a_hi for a_lo, a_hi in allowed_in_stmt))
            )
        else:
            cands = sorted(o for o in start_offs if cur_after < o < blk_e)
        conv_cands = (
            [(if_s, m_e) for if_s, m_e in convergent_start_merges if cur_after < if_s and m_e < blk_e]
            if convergent_start_merges
            else []
        )
        targets = sorted(set(cands) | {if_s for if_s, _ in conv_cands} | {blk_e})
        cond_res = _classify_offsets_in_conditional(
            ft_s,
            scan_start - 1,
            targets,
            precomputed_spans=precomputed_spans,
            env_cache=env_cache,
            env_body_start=fn_b_start,
        )
        for st_off in cands:
            if not cond_res[st_off] and not _CPP_EXCEPTION_KW_RE.search(ft_s, abs_off, st_off):
                return True
        for conv_if_s, conv_m_e in conv_cands:
            if not cond_res[conv_if_s] and not _CPP_EXCEPTION_KW_RE.search(ft_s, abs_off, conv_m_e + 1):
                return True
        # Climb to the enclosing block only when control reaches this block's closing `}` with no exception syntax!
        if cond_res[blk_e] or _CPP_EXCEPTION_KW_RE.search(ft_s, abs_off, blk_e):
            return False
        cur_after = blk_e + 1
        blk = _lookup_nested_span(blk_s - 1, b_pos, b_spans)
    return False


def _extract_lambda_param_names(header_txt: str) -> set[str]:
    """Extract parameter identifier names from a lambda declarator between `]` and `{` (for shadow checking)."""
    lp = header_txt.find("(")
    if lp < 0:
        return set()
    d = 0
    rp = -1
    for idx_h in range(lp, len(header_txt)):
        ch_h = header_txt[idx_h]
        if ch_h == "(":
            d += 1
        elif ch_h == ")":
            d -= 1
            if d == 0:
                rp = idx_h
                break
    if rp <= lp + 1:
        return set()
    param_body = header_txt[lp + 1 : rp]
    names: set[str] = set()
    # Split top-level commas respecting `()`, `{}`, `[]`, `<>`
    parts: list[str] = []
    cur_s = 0
    dp = db = ds = da = 0
    for idx_p, ch_p in enumerate(param_body):
        if ch_p == "(":
            dp += 1
        elif ch_p == ")":
            dp = max(0, dp - 1)
        elif ch_p == "{":
            db += 1
        elif ch_p == "}":
            db = max(0, db - 1)
        elif ch_p == "[":
            ds += 1
        elif ch_p == "]":
            ds = max(0, ds - 1)
        elif ch_p == "<":
            da += 1
        elif ch_p == ">":
            da = max(0, da - 1)
        elif ch_p == "," and dp == db == ds == da == 0:
            parts.append(param_body[cur_s:idx_p])
            cur_s = idx_p + 1
    parts.append(param_body[cur_s:])
    for raw_p in parts:
        # Strip default value `= ...`
        p_lhs = raw_p.split("=", 1)[0].strip()
        while p_lhs.endswith("]"):
            lb = p_lhs.rfind("[")
            if lb < 0:
                break
            p_lhs = p_lhs[:lb].rstrip()
        if not p_lhs:
            continue
        w_p, prev_p = _read_word_backward(p_lhs, len(p_lhs) - 1)
        if w_p and w_p not in _ISO_CPP20_KEYWORDS and prev_p >= 0:
            names.add(w_p)
    return names


def _resolve_lambda_captured_bindings(
    cap_text: str,
    param_names: set[str],
    parent_active: dict[str, str],
    lam_s: int,
    lam_e: int,
) -> list[tuple[int, int, str, str]]:
    """Compute child-lambda local variable bindings inherited via C++11/14/17/20 capture list (`&`, `=`, `off`,
    `&off`, init-captures `[fn = off]` / `[fn{off}]`), preserving inner shadow sentinels `""` and parameter shadowing."""
    if not parent_active:
        return []
    cap_s = cap_text.strip()
    if not cap_s:
        return []
    items: list[str] = []
    cur = 0
    dp = db = ds = da = 0
    for idx_c, ch_c in enumerate(cap_s):
        if ch_c == "(":
            dp += 1
        elif ch_c == ")":
            dp = max(0, dp - 1)
        elif ch_c == "{":
            db += 1
        elif ch_c == "}":
            db = max(0, db - 1)
        elif ch_c == "[":
            ds += 1
        elif ch_c == "]":
            ds = max(0, ds - 1)
        elif ch_c == "<":
            da += 1
        elif ch_c == ">":
            da = max(0, da - 1)
        elif ch_c == "," and dp == db == ds == da == 0:
            items.append(cap_s[cur:idx_c].strip())
            cur = idx_c + 1
    items.append(cap_s[cur:].strip())

    has_default = False
    resolved: dict[str, str] = {}
    explicit_pairs: list[tuple[str, str]] = []
    for it in items:
        if not it:
            continue
        if it in ("&", "="):
            has_default = True
            continue
        # Check for top-level `=` (init-capture `[&fn = off]`, `[fn = std::move(off)]`)
        eq_idx = -1
        dp2 = db2 = ds2 = 0
        for idx_i, ch_i in enumerate(it):
            if ch_i == "(":
                dp2 += 1
            elif ch_i == ")":
                dp2 = max(0, dp2 - 1)
            elif ch_i == "{":
                db2 += 1
            elif ch_i == "}":
                db2 = max(0, db2 - 1)
            elif ch_i == "[":
                ds2 += 1
            elif ch_i == "]":
                ds2 = max(0, ds2 - 1)
            elif ch_i == "=" and dp2 == db2 == ds2 == 0:
                eq_idx = idx_i
                break
        if eq_idx > 0:
            lhs = it[:eq_idx].strip().lstrip("&").replace("...", "").strip()
            rhs = it[eq_idx + 1 :].strip()
            while len(rhs) >= 2 and rhs[0] == "(" and rhs[-1] == ")":
                rhs = rhs[1:-1].strip()
            m_mv = re.fullmatch(r"(?:(?:std\s*::\s*)?move)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)", rhs)
            src_n = m_mv.group(1) if m_mv else rhs
            if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", lhs) and src_n in parent_active:
                explicit_pairs.append((lhs, src_n))
            elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", lhs) and lhs in parent_active:
                # Init-capture rebinds `lhs` to a non-lambda expression -> shadows outer `lhs`!
                resolved[lhs] = ""
            continue
        m_dir = re.fullmatch(r"&?\s*([A-Za-z_][A-Za-z0-9_]*)\s*[({]\s*([A-Za-z_][A-Za-z0-9_]*)\s*[)}]", it)
        if m_dir:
            lhs_d, src_d = m_dir.group(1), m_dir.group(2)
            if src_d in parent_active:
                explicit_pairs.append((lhs_d, src_d))
            elif lhs_d in parent_active:
                resolved[lhs_d] = ""
            continue
        simp = it.lstrip("&").replace("...", "").strip()
        if simp in parent_active:
            explicit_pairs.append((simp, simp))

    if has_default:
        for pname, pqual in parent_active.items():
            resolved.setdefault(pname, pqual)
    for cname, pname in explicit_pairs:
        resolved[cname] = parent_active[pname]
    for param_n in param_names:
        if param_n in resolved:
            resolved[param_n] = ""
    return [(lam_s, lam_e, nm, ql) for nm, ql in resolved.items()]


def _collect_local_lambda_shadows(
    ft: str,
    outer_b_start: int,
    outer_b_end: int,
    lam_names: set[str],
    lam_bind_offs: set[tuple[str, int]],
    existing_skip_spans: list[tuple[int, int]] | None,
    local_tag_var_decls: list[tuple[int, int, str, tuple[str, bool, tuple[str, ...]]]] | None,
) -> list[tuple[int, int, str, str]]:
    """Collect inner non-lambda local declarations shadowing any local lambda variable name in `lam_names`
    (e.g. `struct Noop { void operator()() const {} } off;`, `Noop off;`, `Noop off{};`, `auto off = Noop{};`,
    `void (*off)() = noop;`), returning shadow sentinel bindings `(v_off, blk_end + 1, v_name, "")`."""
    if not lam_names:
        return []
    shadows: list[tuple[int, int, str, str]] = []
    seen_sh: set[tuple[str, int]] = set()
    if local_tag_var_decls:
        for v_off, v_end, v_name, _v_ty in local_tag_var_decls:
            if v_name in lam_names and (v_name, v_off) not in lam_bind_offs:
                shadows.append((v_off, v_end, v_name, ""))
                seen_sh.add((v_name, v_off))

    body_lo = outer_b_start + 1
    body_hi = max(body_lo, outer_b_end - 1)
    body_slice = ft[body_lo:body_hi]
    block_pos, block_spans, _bm = _build_nested_span_index(ft, outer_b_start, outer_b_end, "{", "}", strict_inside=True)
    default_blk = (outer_b_start, max(outer_b_start, outer_b_end - 1))
    skips_sorted = sorted(existing_skip_spans) if existing_skip_spans else []
    skip_starts = [s[0] for s in skips_sorted]

    pat = re.compile(r"\b(?:" + "|".join(re.escape(n) for n in sorted(lam_names)) + r")\b")
    for m in pat.finditer(body_slice):
        v_name = m.group(0)
        abs_v = body_lo + m.start()
        if (v_name, abs_v) in lam_bind_offs or (v_name, abs_v) in seen_sh:
            continue
        if skips_sorted:
            idx_sk = bisect.bisect_right(skip_starts, abs_v) - 1
            if idx_sk >= 0 and skips_sorted[idx_sk][0] <= abs_v < skips_sorted[idx_sk][1]:
                continue
        after_v = body_lo + m.end()
        while after_v < body_hi and ft[after_v].isspace():
            after_v += 1
        if after_v >= body_hi:
            continue
        ch_after = ft[after_v]
        if ch_after not in (";", "=", "{", "(", ",", "[", ")"):
            continue
        if ch_after == "=" and after_v + 1 < body_hi and ft[after_v + 1] == "=":
            continue
        # Walk backward past pointer/ref/cv modifiers (and optional function-pointer `(*off)`)
        k = abs_v - 1
        saw_ptr_or_ref = False
        while k >= body_lo:
            while k >= body_lo and ft[k].isspace():
                k -= 1
            if k >= body_lo and ft[k] in ("*", "&"):
                saw_ptr_or_ref = True
                k -= 1
                continue
            w_mod, pk_mod = _read_word_backward(ft, k)
            if w_mod in ("const", "volatile"):
                k = pk_mod
                continue
            break
        if k >= body_lo and ft[k] == "(" and saw_ptr_or_ref and ch_after == ")":
            k -= 1
            while k >= body_lo and ft[k].isspace():
                k -= 1
        if k < body_lo:
            continue
        is_decl = False
        ch_b = ft[k]
        if ch_b == ">":
            lt_pos = _skip_balanced_backward(ft, k, "<", ">")
            if lt_pos > body_lo:
                w_t, _ = _read_word_backward(ft, lt_pos - 1)
                if w_t and w_t not in _SHADOW_NON_TYPE_WORDS and w_t not in _ISO_CPP20_KEYWORDS:
                    is_decl = True
        elif ch_b == ")":
            lp_d = _skip_balanced_backward(ft, k, "(", ")")
            if lp_d > body_lo:
                w_d, _ = _read_word_backward(ft, lp_d - 1)
                if w_d == "decltype":
                    is_decl = True
        elif ch_b.isalnum() or ch_b == "_":
            w_t, _ = _read_word_backward(ft, k)
            if w_t and w_t not in _SHADOW_NON_TYPE_WORDS and (
                w_t not in _ISO_CPP20_KEYWORDS or w_t in _RVALUE_REF_TYPE_KEYWORDS
            ):
                is_decl = True
        if is_decl:
            _bs, be = _lookup_nested_span(abs_v, block_pos, block_spans) or default_blk
            shadows.append((abs_v, be + 1, v_name, ""))
            seen_sh.add((v_name, abs_v))
    return shadows


def _extract_local_lambda_spans_and_bindings(
    ft: str,
    path: str,
    outer_b_start: int,
    outer_b_end: int,
    outer_def_id: int,
    outer_enclosing_path: tuple[str, ...],
    existing_skip_spans: list[tuple[int, int]] | None,
    line_offsets: list[int],
    next_synth_id_box: list[int],
) -> tuple[
    list[tuple[int, int, str, int, str, tuple[str, ...], str, set[str]]],
    list[tuple[int, int, str, str]],
    list[tuple[str, str, int, int, int]],
    list[tuple[int, int]],
    list[tuple[int, int]],
]:
    """Extract top-level C++11/17/20 local lambdas inside one function body (`auto off = []() { ... };`,
    `auto off{[]{ ... }};`, `auto off = ([]{ ... });`, immediately-invoked `([]() { ... })()`, C++20 generic
    `[]<class T>(T) { ... }`), returning `(lambda_records, var_bindings, iife_calls, skip_spans, degraded_spans)`.
    Strictly iterative, O(body_len)."""
    body_lo = outer_b_start + 1
    body_hi = max(body_lo, outer_b_end - 1)
    if "[" not in ft[body_lo:body_hi]:
        return [], [], [], [], []

    block_pos, block_spans, brace_match_local = _build_nested_span_index(
        ft, outer_b_start, outer_b_end, "{", "}", strict_inside=True
    )
    default_blk = (outer_b_start, max(outer_b_start, outer_b_end - 1))
    lambda_records: list[tuple[int, int, str, int, str, tuple[str, ...], str, set[str]]] = []
    var_bindings: list[tuple[int, int, str, str]] = []
    iife_calls: list[tuple[str, str, int, int, int]] = []
    skip_spans: list[tuple[int, int]] = []
    degraded_spans: list[tuple[int, int]] = []

    skips_sorted = sorted(existing_skip_spans) if existing_skip_spans else []
    skip_starts = [s[0] for s in skips_sorted]

    pos = body_lo
    while pos < body_hi:
        if skips_sorted:
            idx_sk = bisect.bisect_right(skip_starts, pos) - 1
            if idx_sk >= 0 and skips_sorted[idx_sk][0] <= pos < skips_sorted[idx_sk][1]:
                pos = skips_sorted[idx_sk][1]
                continue
        if ft[pos] != "{":
            pos += 1
            continue
        lam_intro = _find_lambda_intro_start(ft, pos)
        if lam_intro < body_lo:
            pos += 1
            continue
        lam_close = brace_match_local.get(pos)
        if lam_close is None or lam_close >= body_hi:
            degraded_spans.append((pos, body_hi))
            break
        cap_text = ""
        cap_end = lam_intro
        if ft[lam_intro] == "[":
            sq_d = 0
            p_sq = lam_intro
            while p_sq < pos:
                if ft[p_sq] == "[":
                    sq_d += 1
                elif ft[p_sq] == "]":
                    sq_d -= 1
                    if sq_d == 0:
                        cap_text = ft[lam_intro + 1 : p_sq]
                        cap_end = p_sq
                        break
                p_sq += 1
        param_names = _extract_lambda_param_names(ft[cap_end + 1 : pos])
        lam_def_id = next_synth_id_box[0]
        next_synth_id_box[0] += 1
        lam_qual = f"<lambda:{path}:{outer_def_id}:{pos}>"
        lambda_records.append(
            (pos, lam_close + 1, "func:<lambda>", lam_def_id, lam_qual, outer_enclosing_path, cap_text, param_names)
        )
        skip_spans.append((pos, lam_close + 1))

        # Unwrap balanced grouping `(...)` around the lambda expression (NEVER call/direct-init parens `foo(...)` / `off(...)`!)
        expr_l = lam_intro
        expr_r = lam_close
        while True:
            lp = expr_l - 1
            while lp >= body_lo and ft[lp].isspace():
                lp -= 1
            rp = expr_r + 1
            while rp < body_hi and ft[rp].isspace():
                rp += 1
            if lp >= body_lo and rp < body_hi and ft[lp] == "(" and ft[rp] == ")":
                pk = lp - 1
                while pk >= body_lo and ft[pk].isspace():
                    pk -= 1
                if pk >= body_lo and (ft[pk].isalnum() or ft[pk] == "_" or ft[pk] in (")", "]", ">")):
                    w_pre, _ = _read_word_backward(ft, pk)
                    if w_pre not in _LAMBDA_INTRO_PREV_KEYWORDS:
                        break
                expr_l = lp
                expr_r = rp
                continue
            break

        # 1. Immediately-invoked lambda (`[...](...) { ... }(...)` or `((...{ ... }))(...)`)
        after_e = expr_r + 1
        while after_e < body_hi and ft[after_e].isspace():
            after_e += 1
        if after_e < body_hi and ft[after_e] == "(":
            ln_i, col_i = _offset_to_line_col(expr_l, line_offsets)
            iife_calls.append((lam_qual, "<lambda>", expr_l, ln_i, col_i))
        else:
            # 2. Named local lambda variable:
            #    - copy-init: `auto off = [...]...{...};`, `auto off = ([...]{...});`, `auto off = {[...]{...}};`
            #    - direct-init: `auto off([...]{...});`, `auto off{[...]{...}};`, `const auto& off{[...]{...}};`
            k = expr_l - 1
            while k >= body_lo and ft[k].isspace():
                k -= 1
            var_name = ""
            var_off = -1
            if k >= body_lo and ft[k] == "=" and (k == body_lo or ft[k - 1] not in ("=", "!", "<", ">")):
                k -= 1
                while k >= body_lo and ft[k].isspace():
                    k -= 1
                cand_w, prev_k = _read_word_backward(ft, k)
                if cand_w and cand_w not in _ISO_CPP20_KEYWORDS:
                    var_name = cand_w
                    var_off = prev_k + 1
            elif k >= body_lo and ft[k] in ("(", "{"):
                opener = ft[k]
                closer = ")" if opener == "(" else "}"
                if after_e < body_hi and ft[after_e] == closer:
                    k2 = k - 1
                    while k2 >= body_lo and ft[k2].isspace():
                        k2 -= 1
                    if opener == "{" and k2 >= body_lo and ft[k2] == "=" and (k2 == body_lo or ft[k2 - 1] not in ("=", "!", "<", ">")):
                        # Copy-list-init: `auto off = { []{ ... } };`
                        k3 = k2 - 1
                        while k3 >= body_lo and ft[k3].isspace():
                            k3 -= 1
                        cand_w, prev_k = _read_word_backward(ft, k3)
                        if cand_w and cand_w not in _ISO_CPP20_KEYWORDS:
                            var_name = cand_w
                            var_off = prev_k + 1
                    else:
                        # Direct-init `auto off([]{...});` / `auto off{[]{...}};` (never callbacks `foo([]{...})`)
                        cand_w, prev_k = _read_word_backward(ft, k2)
                        if cand_w and cand_w not in _ISO_CPP20_KEYWORDS:
                            pk2 = prev_k
                            while pk2 >= body_lo and (ft[pk2].isspace() or ft[pk2] in ("&", "*")):
                                pk2 -= 1
                            kw_b, _ = _read_word_backward(ft, pk2)
                            if kw_b in ("auto", "const", "volatile", "constexpr", "static", "thread_local"):
                                var_name = cand_w
                                var_off = prev_k + 1
            if var_name and var_off >= body_lo:
                _blk_s, blk_e = _lookup_nested_span(var_off, block_pos, block_spans) or default_blk
                var_bindings.append((var_off, blk_e + 1, var_name, lam_qual))
        pos = lam_close + 1

    return lambda_records, var_bindings, iife_calls, skip_spans, degraded_spans


def _propagate_wifi_state_summaries(
    *,
    defs_by_qual: dict[str, list[tuple[str, int]]],
    span_info_by_key: dict[tuple[str, int], tuple[dict[str, Any], int, int, str]],
    span_calls: dict[tuple[str, int], list[tuple[str, str, int, int, int]]],
    direct_all_stops_by_fn: dict[tuple[str, int], set[int]],
    direct_uncond_stops_by_fn: dict[tuple[str, int], set[int]],
    direct_all_starts_by_fn: dict[tuple[str, int], list[int]],
    direct_uncond_starts_by_fn: dict[tuple[str, int], list[int]],
    has_degraded_wifi_stop: bool,
    allow_degraded_stop: bool,
    ensure_calls_classified: Any,
    ensure_dead_classified: Any,
    get_uncond_convergent_merges: Any,
    get_all_convergent_chains: Any,
    get_fn_block_idx: Any,
    cond_cache: dict[tuple[str, int, int], bool],
    dead_cache: dict[tuple[str, int, int], bool],
) -> tuple[
    dict[str, int],
    dict[str, int],
    dict[str, int],
    dict[tuple[str, int], list[int]],
    dict[tuple[str, int], list[int]],
]:
    """Compute symmetric bounded 8-hop helper Wi-Fi state summaries (`stop_depth`, `uncond_start_depth`, and
    `reachable_may_stop_depth`) plus effective restart/stop sets (`effective_starts_by_fn`, `effective_stops_by_fn`).

    - `stop_depth`: EVERY def unconditionally stops Wi-Fi (directly or via convergent `if/else`) with NO subsequent
      direct or `may_restart` Wi-Fi start within exact `_MAX_HELPER_STOP_HOPS` = 8 call edges.
    - `uncond_start_depth`: EVERY def unconditionally starts Wi-Fi (directly or via convergent `if/else`) with NO
      subsequent direct or `may_stop` Wi-Fi stop within exact `_MAX_HELPER_STOP_HOPS` = 8 call edges (never degraded).
    - `reachable_may_stop_depth`: helpers (not in `stop_depth` and not in `uncond_start_depth`) with a statically
      reachable (non-`if(false)`, non-dead) stop path not overridden by a later unconditional start, within 8 hops.
    """
    # Use ONLY true top-level unconditional direct stops/starts as initial masks (NEVER preliminary branch merges
    # computed before helper restarts/stops are resolved!); helpers verified in Steps 2/3 are dropped cleanly below.
    def _direct_uncond_stop_max(fk: tuple[str, int]) -> int | None:
        d_uncond = direct_uncond_stops_by_fn.get(fk)
        return max(d_uncond) if d_uncond else None

    # 1a. Conservative `may_restart_wifi_fns` (direct, conditional, or transitive up to 8 hops without direct stop after)
    may_restart_wifi_fns: set[str] = set()
    for qual_name, fn_defs in defs_by_qual.items():
        if qual_name.rsplit("::", 1)[-1] in _EXCLUDED_HELPER_CALLEES:
            continue
        for fk in fn_defs:
            d_starts = direct_all_starts_by_fn.get(fk)
            if not d_starts:
                continue
            max_du = _direct_uncond_stop_max(fk)
            if max_du is None or max(d_starts) > max_du:
                may_restart_wifi_fns.add(qual_name)
                break
    for _r_hop in range(1, _MAX_HELPER_STOP_HOPS):
        if not may_restart_wifi_fns:
            break
        next_restarts: set[str] = set()
        for qual_name, fn_defs in defs_by_qual.items():
            if qual_name in may_restart_wifi_fns or qual_name.rsplit("::", 1)[-1] in _EXCLUDED_HELPER_CALLEES:
                continue
            for fk in fn_defs:
                r_call_offs = [
                    abs_off
                    for target_qual, _callee, abs_off, _ln, _col in span_calls.get(fk, ())
                    if target_qual in may_restart_wifi_fns
                ]
                if not r_call_offs:
                    continue
                max_du = _direct_uncond_stop_max(fk)
                if max_du is None or max(r_call_offs) > max_du:
                    next_restarts.add(qual_name)
                    break
        if not next_restarts:
            break
        may_restart_wifi_fns.update(next_restarts)

    # 1b. Conservative `may_stop_wifi_fns` (symmetric dual: blocks claiming a helper guaranteed Wi-Fi stayed ON!)
    def _direct_uncond_start_max(fk: tuple[str, int]) -> int | None:
        d_u_st = direct_uncond_starts_by_fn.get(fk)
        return max(d_u_st) if d_u_st else None

    may_stop_wifi_fns: set[str] = set()
    for qual_name, fn_defs in defs_by_qual.items():
        if qual_name.rsplit("::", 1)[-1] in _EXCLUDED_HELPER_CALLEES:
            continue
        for fk in fn_defs:
            d_stops = direct_all_stops_by_fn.get(fk)
            if not d_stops:
                continue
            max_dw = _direct_uncond_start_max(fk)
            if max_dw is None or max(d_stops) > max_dw:
                may_stop_wifi_fns.add(qual_name)
                break
    for _s_hop_m in range(1, _MAX_HELPER_STOP_HOPS):
        if not may_stop_wifi_fns and not allow_degraded_stop:
            break
        next_stops_m: set[str] = set()
        for qual_name, fn_defs in defs_by_qual.items():
            if qual_name in may_stop_wifi_fns or qual_name.rsplit("::", 1)[-1] in _EXCLUDED_HELPER_CALLEES:
                continue
            for fk in fn_defs:
                s_call_offs = [
                    abs_off
                    for target_qual, _callee, abs_off, _ln, _col in span_calls.get(fk, ())
                    if target_qual in may_stop_wifi_fns or target_qual == _DEGRADED_STOP_QUAL
                ]
                if not s_call_offs:
                    continue
                max_dw = _direct_uncond_start_max(fk)
                if max_dw is None or max(s_call_offs) > max_dw:
                    next_stops_m.add(qual_name)
                    break
        if not next_stops_m:
            break
        may_stop_wifi_fns.update(next_stops_m)

    def _build_effective_starts(fk: tuple[str, int]) -> list[int]:
        base_s = list(direct_all_starts_by_fn.get(fk, ()))
        if may_restart_wifi_fns:
            for target_qual, _callee, abs_off, _ln, _col in span_calls.get(fk, ()):
                if target_qual in may_restart_wifi_fns:
                    base_s.append(abs_off)
        if len(base_s) > 1:
            base_s.sort()
        return base_s

    def _build_effective_stops(fk: tuple[str, int]) -> list[int]:
        base_sp = list(direct_all_stops_by_fn.get(fk, ()))
        if may_stop_wifi_fns or allow_degraded_stop:
            for target_qual, _callee, abs_off, _ln, _col in span_calls.get(fk, ()):
                if target_qual in may_stop_wifi_fns or target_qual == _DEGRADED_STOP_QUAL:
                    base_sp.append(abs_off)
        if len(base_sp) > 1:
            base_sp.sort()
        return base_sp

    effective_starts_by_fn: dict[tuple[str, int], list[int]] = {
        fk: _build_effective_starts(fk) for fk in span_info_by_key
    }
    effective_stops_by_fn: dict[tuple[str, int], list[int]] = {
        fk: _build_effective_stops(fk) for fk in span_info_by_key
    }

    # 2. Unified synchronous 0..7 hop propagation for guaranteed Wi-Fi stops (`stop_depth`)
    stop_depth: dict[str, int] = {}
    for qual_name, fn_defs in defs_by_qual.items():
        if qual_name.rsplit("::", 1)[-1] in _EXCLUDED_HELPER_CALLEES:
            continue
        all_defs_stop0 = True
        for fk in fn_defs:
            d_all = direct_all_stops_by_fn.get(fk)
            if not d_all:
                all_defs_stop0 = False
                break
            eff_st = effective_starts_by_fn.get(fk, ())
            d_uncond = direct_uncond_stops_by_fn.get(fk, set())
            if d_uncond and not any(st > max(d_uncond) for st in eff_st):
                continue
            merges0 = get_uncond_convergent_merges(fk, d_all, eff_st)
            if not (merges0 and not any(st > max(merges0) for st in eff_st)):
                all_defs_stop0 = False
                break
        if all_defs_stop0:
            stop_depth[qual_name] = 0

    if allow_degraded_stop and (has_degraded_wifi_stop or stop_depth):
        stop_depth[_DEGRADED_STOP_QUAL] = 0

    def _drop_verified_stops_from_restarts(newly_verified: set[str]) -> None:
        removed = newly_verified & may_restart_wifi_fns
        if not removed:
            return
        may_restart_wifi_fns.difference_update(removed)
        for fk_u in span_info_by_key:
            if any(tgt in removed for tgt, _, _, _, _ in span_calls.get(fk_u, ())):
                effective_starts_by_fn[fk_u] = _build_effective_starts(fk_u)

    _drop_verified_stops_from_restarts(set(stop_depth.keys()))

    for hop in range(1, _MAX_HELPER_STOP_HOPS):
        prev_ready = frozenset(stop_depth.keys())
        if not prev_ready:
            break
        next_layer: list[str] = []
        for qual_name, fn_defs in defs_by_qual.items():
            if qual_name in prev_ready or qual_name.rsplit("::", 1)[-1] in _EXCLUDED_HELPER_CALLEES:
                continue
            all_defs_uncond_stop = True
            for fk in fn_defs:
                cand_offs = [
                    abs_off
                    for target_qual, _callee, abs_off, _ln, _col in span_calls.get(fk, ())
                    if target_qual in prev_ready
                ]
                d_all = direct_all_stops_by_fn.get(fk)
                if not cand_offs and not d_all:
                    all_defs_uncond_stop = False
                    break
                eff_st = effective_starts_by_fn.get(fk, ())
                cur_uncond = set(direct_uncond_stops_by_fn.get(fk, ()))
                if cand_offs:
                    ensure_calls_classified(fk[0], fk[1], cand_offs)
                    cur_uncond.update(off for off in cand_offs if not cond_cache[(fk[0], fk[1], off)])
                if cur_uncond and not any(st > max(cur_uncond) for st in eff_st):
                    continue
                cur_all = set(d_all) if d_all else set()
                cur_all.update(cand_offs)
                merges_h = get_uncond_convergent_merges(fk, cur_all, eff_st)
                if not (merges_h and not any(st > max(merges_h) for st in eff_st)):
                    all_defs_uncond_stop = False
                    break
            if all_defs_uncond_stop:
                next_layer.append(qual_name)
        if not next_layer:
            break
        for q in next_layer:
            stop_depth[q] = hop
        _drop_verified_stops_from_restarts(set(next_layer))

    # 3. Unified synchronous 0..7 hop propagation for guaranteed Wi-Fi starts (`uncond_start_depth`),
    # strictly excluding `stop_depth` and `_DEGRADED_STOP_QUAL` and checking `effective_stops_by_fn` on every branch
    # and post-merge tail so no path that might stop Wi-Fi afterward can ever trigger a false `FAIL`!
    uncond_start_depth: dict[str, int] = {}

    def _drop_verified_starts_from_stops(newly_started: set[str]) -> None:
        removed_s = newly_started & may_stop_wifi_fns
        if not removed_s:
            return
        may_stop_wifi_fns.difference_update(removed_s)
        for fk_s in span_info_by_key:
            if any(tgt in removed_s for tgt, _, _, _, _ in span_calls.get(fk_s, ())):
                effective_stops_by_fn[fk_s] = _build_effective_stops(fk_s)

    if may_restart_wifi_fns:
        for qual_name, fn_defs in defs_by_qual.items():
            if qual_name in stop_depth or qual_name not in may_restart_wifi_fns:
                continue
            if qual_name.rsplit("::", 1)[-1] in _EXCLUDED_HELPER_CALLEES:
                continue
            all_u_start0 = True
            for fk in fn_defs:
                d_all_st = direct_all_starts_by_fn.get(fk)
                if not d_all_st:
                    all_u_start0 = False
                    break
                eff_sp = effective_stops_by_fn.get(fk, ())
                u_sts = direct_uncond_starts_by_fn.get(fk)
                if u_sts and not any(sp > max(u_sts) for sp in eff_sp):
                    continue
                st_merges0 = get_uncond_convergent_merges(fk, set(d_all_st), eff_sp)
                if not (st_merges0 and not any(sp > max(st_merges0) for sp in eff_sp)):
                    all_u_start0 = False
                    break
            if all_u_start0:
                uncond_start_depth[qual_name] = 0
        _drop_verified_starts_from_stops(set(uncond_start_depth.keys()))

        for s_hop in range(1, _MAX_HELPER_STOP_HOPS):
            prev_st_ready = frozenset(uncond_start_depth.keys())
            if not prev_st_ready:
                break
            next_st_layer: list[str] = []
            for qual_name, fn_defs in defs_by_qual.items():
                if (
                    qual_name in prev_st_ready
                    or qual_name in stop_depth
                    or qual_name not in may_restart_wifi_fns
                    or qual_name.rsplit("::", 1)[-1] in _EXCLUDED_HELPER_CALLEES
                ):
                    continue
                all_u_start_h = True
                for fk in fn_defs:
                    st_offs = [
                        abs_off
                        for tgt, _, abs_off, _, _ in span_calls.get(fk, ())
                        if tgt in prev_st_ready
                    ]
                    d_all_st = direct_all_starts_by_fn.get(fk)
                    if not st_offs and not d_all_st:
                        all_u_start_h = False
                        break
                    eff_sp = effective_stops_by_fn.get(fk, ())
                    cur_u_starts = set(direct_uncond_starts_by_fn.get(fk, ()))
                    if st_offs:
                        ensure_calls_classified(fk[0], fk[1], st_offs)
                        cur_u_starts.update(o for o in st_offs if not cond_cache[(fk[0], fk[1], o)])
                    if cur_u_starts and not any(sp > max(cur_u_starts) for sp in eff_sp):
                        continue
                    cur_all_starts = set(d_all_st) if d_all_st else set()
                    cur_all_starts.update(st_offs)
                    st_merges_h = get_uncond_convergent_merges(fk, cur_all_starts, eff_sp)
                    if not (st_merges_h and not any(sp > max(st_merges_h) for sp in eff_sp)):
                        all_u_start_h = False
                        break
                if all_u_start_h:
                    next_st_layer.append(qual_name)
            if not next_st_layer:
                break
            for q in next_st_layer:
                uncond_start_depth[q] = s_hop
            _drop_verified_starts_from_stops(set(next_st_layer))

    # 4. Bounded 0..7 hop propagation for statically REACHABLE `possible_stop` helpers (`maybeStop(pin)` where
    #    `if (x) WiFi.mode(WIFI_OFF)` is NOT statically dead like `if (false)` and NOT overridden by a guaranteed
    #    post-stop restart!), so callers calling `maybeStop(digitalRead(13))` before `analogRead(14)` degrade to WARN
    #    while `if (false) doStop();` and `void dead() { if (false) WiFi.mode(WIFI_OFF); }` strictly remain FAIL!
    def _max_verified_uncond_start_for_fn(fk: tuple[str, int]) -> int | None:
        best_w: int | None = None
        d_uw = direct_uncond_starts_by_fn.get(fk)
        if d_uw:
            best_w = max(d_uw)
        if uncond_start_depth:
            w_calls = [
                abs_off
                for tgt, _, abs_off, _, _ in span_calls.get(fk, ())
                if tgt in uncond_start_depth
            ]
            if w_calls:
                ensure_calls_classified(fk[0], fk[1], w_calls)
                for o_w in w_calls:
                    if not cond_cache[(fk[0], fk[1], o_w)] and (best_w is None or o_w > best_w):
                        best_w = o_w
        return best_w

    def _all_uncond_start_offs_for_fn(fk: tuple[str, int]) -> set[int]:
        s_offs = set(direct_all_starts_by_fn.get(fk, ()))
        if uncond_start_depth:
            for tgt, _, abs_off, _, _ in span_calls.get(fk, ()):
                if tgt in uncond_start_depth:
                    s_offs.add(abs_off)
        return s_offs

    def _is_fn_stop_cancelled(fk: tuple[str, int], off: int, fn_start_offs: set[int]) -> bool:
        if not fn_start_offs:
            return False
        info_fk = span_info_by_key.get(fk)
        if info_fk is None:
            return False
        meta_fk, fn_bs, _fn_be, _fn_k = info_fk
        all_fn_stops = set(direct_all_stops_by_fn.get(fk, ())) | set(effective_stops_by_fn.get(fk, ()))
        if stop_depth or reachable_may_stop_depth:
            for tgt_s, _, abs_s, _, _ in span_calls.get(fk, ()):
                if tgt_s in stop_depth or tgt_s in reachable_may_stop_depth:
                    all_fn_stops.add(abs_s)
        conv_starts = get_all_convergent_chains(fk, fn_start_offs, sorted(all_fn_stops))
        return _is_stop_cancelled_in_same_block(
            meta_fk["full_text"],
            fn_bs,
            off,
            fn_start_offs,
            get_fn_block_idx(fk),
            precomputed_spans=meta_fk.get("func_spans"),
            env_cache=meta_fk.get("initial_env_cache"),
            convergent_start_merges=conv_starts,
        )

    reachable_may_stop_depth: dict[str, int] = {}
    for qual_name, fn_defs in defs_by_qual.items():
        if qual_name in stop_depth or qual_name in uncond_start_depth:
            continue
        if qual_name.rsplit("::", 1)[-1] in _EXCLUDED_HELPER_CALLEES:
            continue
        for fk in fn_defs:
            d_stops = direct_all_stops_by_fn.get(fk)
            if not d_stops:
                continue
            stop_list = sorted(d_stops)
            ensure_dead_classified(fk[0], fk[1], stop_list)
            fn_st_offs = _all_uncond_start_offs_for_fn(fk)
            live_stops = [
                o
                for o in stop_list
                if not dead_cache[(fk[0], fk[1], o)] and not _is_fn_stop_cancelled(fk, o, fn_st_offs)
            ]
            if not live_stops:
                continue
            max_uw = _max_verified_uncond_start_for_fn(fk)
            if max_uw is None or max(live_stops) > max_uw:
                reachable_may_stop_depth[qual_name] = 0
                break

    for m_hop in range(1, _MAX_HELPER_STOP_HOPS):
        # Strictly respect origin hop depth (`d < m_hop`) so a depth-7 `stop_depth` node (8 edges from `setup()`)
        # NEVER leaks into `reachable_may_stop_depth` at depth 8 (9 edges)!
        prev_ms_ready = frozenset(q for q, d in stop_depth.items() if d < m_hop) | frozenset(
            reachable_may_stop_depth.keys()
        )
        if not prev_ms_ready:
            if not any(d >= m_hop for d in stop_depth.values()):
                break
            continue
        next_ms_layer: list[str] = []
        for qual_name, fn_defs in defs_by_qual.items():
            if (
                qual_name in stop_depth
                or qual_name in prev_ms_ready
                or qual_name in uncond_start_depth
                or qual_name.rsplit("::", 1)[-1] in _EXCLUDED_HELPER_CALLEES
            ):
                continue
            for fk in fn_defs:
                ms_offs = [
                    abs_off
                    for tgt, _, abs_off, _, _ in span_calls.get(fk, ())
                    if tgt in prev_ms_ready
                ]
                if not ms_offs:
                    continue
                ensure_dead_classified(fk[0], fk[1], ms_offs)
                fn_st_offs = _all_uncond_start_offs_for_fn(fk)
                live_ms = [
                    o
                    for o in ms_offs
                    if not dead_cache[(fk[0], fk[1], o)] and not _is_fn_stop_cancelled(fk, o, fn_st_offs)
                ]
                if not live_ms:
                    continue
                max_uw = _max_verified_uncond_start_for_fn(fk)
                if max_uw is None or max(live_ms) > max_uw:
                    next_ms_layer.append(qual_name)
                    break
        if next_ms_layer:
            for q in next_ms_layer:
                reachable_may_stop_depth[q] = m_hop
        elif not any(d >= m_hop for d in stop_depth.values()):
            break

    return stop_depth, uncond_start_depth, reachable_may_stop_depth, effective_starts_by_fn, effective_stops_by_fn


def _propagate_helper_wifi_stops(
    scan_metas: list[dict[str, Any]],
    wifi_starts: list[dict[str, Any]],
    wifi_stops: list[dict[str, Any]],
) -> None:
    """Unified single-pass propagation of UNCONDITIONAL Wi-Fi radio stops and restarts (direct + exhaustive
    convergent `if / else if / else` branches + same-project helpers + local `struct`/`class` methods up to
    exact `_MAX_HELPER_STOP_HOPS` = 8 call edges).

    Preserves conditionality at every hop, preserves exact origin hop depth so unrelated convergent helpers NEVER
    widen the 8-hop bound, propagates helper-mediated Wi-Fi restarts symmetrically without false `FAIL`s, and
    resolves qualified/namespaced/static/member/local-type calls with ISO C++ scope-level shadowing.
    """
    if not wifi_stops and not wifi_starts:
        return

    # Index direct built-in Wi-Fi starts and stops by (file, scope_id) BEFORE any propagation!
    direct_all_starts_by_fn: dict[tuple[str, int], list[int]] = {}
    direct_uncond_starts_by_fn: dict[tuple[str, int], list[int]] = {}
    for w in wifi_starts:
        sid = int(w.get("scope_id", 0))
        if sid <= 0 or w.get("scope") == "degraded":
            continue
        fk = (str(w["file"]), sid)
        off_w = int(w.get("offset", 0))
        direct_all_starts_by_fn.setdefault(fk, []).append(off_w)
        if not w.get("conditional"):
            direct_uncond_starts_by_fn.setdefault(fk, []).append(off_w)
    for st_list in direct_all_starts_by_fn.values():
        st_list.sort()
    for st_list in direct_uncond_starts_by_fn.values():
        st_list.sort()

    direct_all_stops_by_fn: dict[tuple[str, int], set[int]] = {}
    direct_uncond_stops_by_fn: dict[tuple[str, int], set[int]] = {}
    has_degraded_wifi_stop = False
    for s in wifi_stops:
        if s.get("scope") == "degraded":
            has_degraded_wifi_stop = True
        else:
            sid = int(s.get("scope_id", 0))
            if sid <= 0:
                continue
            fk = (str(s["file"]), sid)
            off_s = int(s.get("offset", 0))
            direct_all_stops_by_fn.setdefault(fk, set()).add(off_s)
            if not s.get("conditional"):
                direct_uncond_stops_by_fn.setdefault(fk, set()).add(off_s)

    if not direct_all_stops_by_fn and not direct_all_starts_by_fn and not has_degraded_wifi_stop:
        return

    # Collect all scanned function definitions (plus inline methods of function-local `struct`/`class`/`union`
    # definitions) keyed by canonical qualified name!
    # Record tuple: (meta, b_start, b_end, kind, def_id, qual_name, enclosing_path)
    span_records: list[tuple[dict[str, Any], int, int, str, int, str, tuple[str, ...]]] = []
    span_info_by_key: dict[tuple[str, int], tuple[dict[str, Any], int, int, str]] = {}
    defs_by_qual: dict[str, list[tuple[str, int]]] = {}
    short_to_quals: dict[str, set[str]] = {}
    qual_first_off_by_file: dict[str, dict[str, int]] = {}
    qual_source_files: dict[str, set[str]] = {}
    local_tag_bindings_by_fn: dict[tuple[str, int], list[tuple[int, int, str, str, bool]]] = {}
    local_tag_var_decls_by_fn: dict[tuple[str, int], list[tuple[int, int, str, tuple[str, bool, tuple[str, ...]]]]] = {}
    local_tag_skip_spans_by_fn: dict[tuple[str, int], list[tuple[int, int]]] = {}
    local_method_owner_tag: dict[tuple[str, int], tuple[str, str]] = {}
    local_lambda_owner_fn: dict[tuple[str, int], tuple[str, int]] = {}
    local_lambda_vars_by_fn: dict[tuple[str, int], list[tuple[int, int, str, str]]] = {}
    local_lambda_var_names_by_fn: dict[tuple[str, int], set[str]] = {}
    iife_calls_by_fn: dict[tuple[str, int], list[tuple[str, str, int, int, int]]] = {}
    local_event_rebind: dict[tuple[str, int], tuple[str, int, bool]] = {}

    for meta in scan_metas:
        path = meta["path"]
        ft_m = meta["full_text"]
        qual_by_id = meta.get("span_qual_by_id") or {}
        fn_first_f = qual_first_off_by_file.setdefault(path, {})
        max_existing_id = max((d_id for _, _, _, d_id in meta["func_spans"]), default=0)
        next_synth_id_box = [max_existing_id + 1000]
        for b_start, b_end, kind, def_id in meta["func_spans"]:
            if def_id <= 0 or kind == "degraded":
                continue
            fk = (path, def_id)
            span_info_by_key[fk] = (meta, b_start, b_end, kind)
            qual_name, enclosing_path = qual_by_id.get(def_id, ("", ()))
            if not qual_name:
                continue
            short_name = qual_name.rsplit("::", 1)[-1]
            span_records.append((meta, b_start, b_end, kind, def_id, qual_name, enclosing_path))
            defs_by_qual.setdefault(qual_name, []).append(fk)
            short_to_quals.setdefault(short_name, set()).add(qual_name)
            prev_fo = fn_first_f.get(qual_name)
            if prev_fo is None or b_start < prev_fo:
                fn_first_f[qual_name] = b_start
            qual_source_files.setdefault(qual_name, set()).add(path)

            # Extract any function-local `struct`/`class`/`union` declarations, inline methods, and trailing declarators!
            lt_binds, lt_methods, lt_skips, lt_degs, lt_var_decls = _extract_local_tag_spans_and_methods(
                ft_m, path, b_start, b_end, def_id, enclosing_path, next_synth_id_box
            )
            if lt_binds:
                local_tag_bindings_by_fn[fk] = lt_binds
            if lt_var_decls:
                local_tag_var_decls_by_fn[fk] = lt_var_decls
            if lt_skips:
                local_tag_skip_spans_by_fn[fk] = lt_skips
                # Reassign any direct stops/starts lying inside local-type method spans from enclosing function to the method!
                outer_stops = direct_all_stops_by_fn.get(fk)
                outer_starts = direct_all_starts_by_fn.get(fk)
                if lt_degs and outer_stops:
                    for dg_s, dg_e in lt_degs:
                        if any(dg_s <= o < dg_e for o in outer_stops):
                            has_degraded_wifi_stop = True
                            break
                for m_s, m_e, m_kind, m_def_id, m_qual, m_encl, lt_name, tag_qual in lt_methods:
                    m_fk = (path, m_def_id)
                    m_short = m_qual.rsplit("::", 1)[-1]
                    m_disp_scope = f"func:{lt_name}::{m_short}"
                    span_info_by_key[m_fk] = (meta, m_s, m_e, m_disp_scope)
                    span_records.append((meta, m_s, m_e, m_disp_scope, m_def_id, m_qual, m_encl))
                    defs_by_qual.setdefault(m_qual, []).append(m_fk)
                    short_to_quals.setdefault(m_short, set()).add(m_qual)
                    fn_first_f[m_qual] = m_s
                    qual_source_files.setdefault(m_qual, set()).add(path)
                    local_method_owner_tag[m_fk] = (lt_name, tag_qual)
                    if outer_stops:
                        m_stop_offs = sorted(o for o in outer_stops if m_s <= o < m_e)
                        if m_stop_offs:
                            direct_all_stops_by_fn[m_fk] = set(m_stop_offs)
                            m_cond_s = _classify_offsets_in_conditional(
                                ft_m, m_s, m_stop_offs, precomputed_spans=meta["func_spans"], env_cache=None
                            )
                            for o_s in m_stop_offs:
                                local_event_rebind[(path, o_s)] = (m_disp_scope, m_def_id, bool(m_cond_s[o_s]))
                            m_u_s = {o for o in m_stop_offs if not m_cond_s[o]}
                            if m_u_s:
                                direct_uncond_stops_by_fn[m_fk] = m_u_s
                    if outer_starts:
                        m_start_offs = sorted(o for o in outer_starts if m_s <= o < m_e)
                        if m_start_offs:
                            direct_all_starts_by_fn[m_fk] = m_start_offs
                            m_cond_w = _classify_offsets_in_conditional(
                                ft_m, m_s, m_start_offs, precomputed_spans=meta["func_spans"], env_cache=None
                            )
                            for o_w in m_start_offs:
                                local_event_rebind[(path, o_w)] = (m_disp_scope, m_def_id, bool(m_cond_w[o_w]))
                            m_u_w = [o for o in m_start_offs if not m_cond_w[o]]
                            if m_u_w:
                                direct_uncond_starts_by_fn[m_fk] = m_u_w
                # Strip local-type body offsets from the enclosing function's own direct stops/starts
                if outer_stops:
                    kept_s = {o for o in outer_stops if not any(sk_s <= o < sk_e for sk_s, sk_e in lt_skips)}
                    if kept_s:
                        direct_all_stops_by_fn[fk] = kept_s
                    else:
                        direct_all_stops_by_fn.pop(fk, None)
                    outer_u_s = direct_uncond_stops_by_fn.get(fk)
                    if outer_u_s:
                        kept_us = {o for o in outer_u_s if not any(sk_s <= o < sk_e for sk_s, sk_e in lt_skips)}
                        if kept_us:
                            direct_uncond_stops_by_fn[fk] = kept_us
                        else:
                            direct_uncond_stops_by_fn.pop(fk, None)
                if outer_starts:
                    kept_w = [o for o in outer_starts if not any(sk_s <= o < sk_e for sk_s, sk_e in lt_skips)]
                    if kept_w:
                        direct_all_starts_by_fn[fk] = kept_w
                    else:
                        direct_all_starts_by_fn.pop(fk, None)
                    outer_u_w = direct_uncond_starts_by_fn.get(fk)
                    if outer_u_w:
                        kept_uw = [o for o in outer_u_w if not any(sk_s <= o < sk_e for sk_s, sk_e in lt_skips)]
                        if kept_uw:
                            direct_uncond_starts_by_fn[fk] = kept_uw
                        else:
                            direct_uncond_starts_by_fn.pop(fk, None)

        # Iteratively extract C++11/17/20 local lambdas (up to depth 8, zero recursion) inside all scanned functions
        # and local-struct methods so invoked lambdas (`auto off = [](){...}; off();`, IIFEs, C++20 generic lambdas)
        # participate in bounded 8-hop propagation while uninvoked lambdas stay strictly isolated!
        lam_work: list[tuple[dict[str, Any], int, int, int, tuple[str, ...], int]] = [
            (r_meta, r_bs, r_be, r_did, r_encl, 0)
            for r_meta, r_bs, r_be, _r_k, r_did, _r_q, r_encl in span_records
            if r_meta["path"] == path
        ]
        while lam_work:
            l_meta, l_bs, l_be, l_did, l_encl, l_dep = lam_work.pop()
            if l_dep >= _MAX_HELPER_STOP_HOPS:
                continue
            l_fk = (path, l_did)
            l_recs, l_vbinds, l_iifes, l_skips, l_degs = _extract_local_lambda_spans_and_bindings(
                ft_m,
                path,
                l_bs,
                l_be,
                l_did,
                l_encl,
                local_tag_skip_spans_by_fn.get(l_fk),
                l_meta["line_offsets"],
                next_synth_id_box,
            )
            if l_vbinds:
                local_lambda_vars_by_fn.setdefault(l_fk, []).extend(l_vbinds)
                local_lambda_var_names_by_fn.setdefault(l_fk, set()).update(vb[2] for vb in l_vbinds)
            if l_iifes:
                iife_calls_by_fn[l_fk] = l_iifes
            if l_skips:
                local_tag_skip_spans_by_fn.setdefault(l_fk, []).extend(l_skips)
            # Record any inner non-lambda callable shadowing outer/inherited local lambda names BEFORE child capture inheritance!
            l_lam_names_all = local_lambda_var_names_by_fn.get(l_fk)
            if l_lam_names_all:
                lam_bind_offs_now = {
                    (vb_n, vb_o) for vb_o, _vb_e, vb_n, vb_q in local_lambda_vars_by_fn.get(l_fk, ()) if vb_q
                }
                l_shadows = _collect_local_lambda_shadows(
                    ft_m,
                    l_bs,
                    l_be,
                    l_lam_names_all,
                    lam_bind_offs_now,
                    local_tag_skip_spans_by_fn.get(l_fk),
                    local_tag_var_decls_by_fn.get(l_fk),
                )
                if l_shadows:
                    local_lambda_vars_by_fn.setdefault(l_fk, []).extend(l_shadows)
                local_lambda_vars_by_fn[l_fk].sort(key=lambda vb: (vb[0], vb[1]))
            if l_skips:
                outer_stops = direct_all_stops_by_fn.get(l_fk)
                outer_starts = direct_all_starts_by_fn.get(l_fk)
                if l_degs and outer_stops:
                    for dg_s, dg_e in l_degs:
                        if any(dg_s <= o < dg_e for o in outer_stops):
                            has_degraded_wifi_stop = True
                            break
                parent_lam_binds = local_lambda_vars_by_fn.get(l_fk, ())
                for lam_s, lam_e, lam_disp, lam_did, lam_qual, lam_encl, lam_cap, lam_params in l_recs:
                    lam_fk = (path, lam_did)
                    span_info_by_key[lam_fk] = (l_meta, lam_s, lam_e, lam_disp)
                    span_records.append((l_meta, lam_s, lam_e, lam_disp, lam_did, lam_qual, lam_encl))
                    defs_by_qual.setdefault(lam_qual, []).append(lam_fk)
                    fn_first_f[lam_qual] = lam_s
                    qual_source_files.setdefault(lam_qual, set()).add(path)
                    local_lambda_owner_fn[lam_fk] = l_fk
                    if parent_lam_binds and lam_cap.strip():
                        parent_active: dict[str, str] = {}
                        for vb_o, vb_e, vb_n, vb_q in parent_lam_binds:
                            if vb_o < lam_s < vb_e:
                                parent_active[vb_n] = vb_q
                        inh_binds = _resolve_lambda_captured_bindings(lam_cap, lam_params, parent_active, lam_s, lam_e)
                        if inh_binds:
                            local_lambda_vars_by_fn.setdefault(lam_fk, []).extend(inh_binds)
                            local_lambda_var_names_by_fn.setdefault(lam_fk, set()).update(ib[2] for ib in inh_binds)
                    if outer_stops:
                        lam_stop_offs = sorted(o for o in outer_stops if lam_s <= o < lam_e)
                        if lam_stop_offs:
                            direct_all_stops_by_fn[lam_fk] = set(lam_stop_offs)
                            lam_cond_s = _classify_offsets_in_conditional(
                                ft_m, lam_s, lam_stop_offs, precomputed_spans=l_meta["func_spans"], env_cache=None
                            )
                            for o_s in lam_stop_offs:
                                local_event_rebind[(path, o_s)] = (lam_disp, lam_did, bool(lam_cond_s[o_s]))
                            lam_u_s = {o for o in lam_stop_offs if not lam_cond_s[o]}
                            if lam_u_s:
                                direct_uncond_stops_by_fn[lam_fk] = lam_u_s
                    if outer_starts:
                        lam_start_offs = sorted(o for o in outer_starts if lam_s <= o < lam_e)
                        if lam_start_offs:
                            direct_all_starts_by_fn[lam_fk] = lam_start_offs
                            lam_cond_w = _classify_offsets_in_conditional(
                                ft_m, lam_s, lam_start_offs, precomputed_spans=l_meta["func_spans"], env_cache=None
                            )
                            for o_w in lam_start_offs:
                                local_event_rebind[(path, o_w)] = (lam_disp, lam_did, bool(lam_cond_w[o_w]))
                            lam_u_w = [o for o in lam_start_offs if not lam_cond_w[o]]
                            if lam_u_w:
                                direct_uncond_starts_by_fn[lam_fk] = lam_u_w
                    lam_work.append((l_meta, lam_s, lam_e, lam_did, lam_encl, l_dep + 1))
                # Strip lambda body offsets from the enclosing function's own direct stops/starts
                if outer_stops:
                    kept_s = {o for o in outer_stops if not any(sk_s <= o < sk_e for sk_s, sk_e in l_skips)}
                    if kept_s:
                        direct_all_stops_by_fn[l_fk] = kept_s
                    else:
                        direct_all_stops_by_fn.pop(l_fk, None)
                    outer_u_s = direct_uncond_stops_by_fn.get(l_fk)
                    if outer_u_s:
                        kept_us = {o for o in outer_u_s if not any(sk_s <= o < sk_e for sk_s, sk_e in l_skips)}
                        if kept_us:
                            direct_uncond_stops_by_fn[l_fk] = kept_us
                        else:
                            direct_uncond_stops_by_fn.pop(l_fk, None)
                if outer_starts:
                    kept_w = [o for o in outer_starts if not any(sk_s <= o < sk_e for sk_s, sk_e in l_skips)]
                    if kept_w:
                        direct_all_starts_by_fn[l_fk] = kept_w
                    else:
                        direct_all_starts_by_fn.pop(l_fk, None)
                    outer_u_w = direct_uncond_starts_by_fn.get(l_fk)
                    if outer_u_w:
                        kept_uw = [o for o in outer_u_w if not any(sk_s <= o < sk_e for sk_s, sk_e in l_skips)]
                        if kept_uw:
                            direct_uncond_starts_by_fn[l_fk] = kept_uw
                        else:
                            direct_uncond_starts_by_fn.pop(l_fk, None)

    # Synchronize exported `wifi_stops` and `wifi_starts` event attribution for local-struct method bodies so
    # uncalled local methods are never attributed to `setup()` / `loop()`!
    if local_event_rebind:
        for ev in wifi_stops:
            rb = local_event_rebind.get((str(ev["file"]), int(ev.get("offset", -1))))
            if rb is not None:
                ev["scope"], ev["scope_id"], ev["conditional"] = rb
        for ev in wifi_starts:
            rb = local_event_rebind.get((str(ev["file"]), int(ev.get("offset", -1))))
            if rb is not None:
                ev["scope"], ev["scope_id"], ev["conditional"] = rb

    # Shared lazy caches for call-site / branch conditionality, dead-code reachability, and parsed `if / else` structures
    cond_cache: dict[tuple[str, int, int], bool] = {}
    dead_cache: dict[tuple[str, int, int], bool] = {}
    parsed_branch_cache: dict[tuple[str, int], Any] = {}

    def _ensure_calls_classified(path: str, def_id: int, offsets: list[int]) -> None:
        missing = [off for off in offsets if (path, def_id, off) not in cond_cache]
        if not missing:
            return
        meta_obj, fn_b_start, _fn_b_end, _fn_kind = span_info_by_key[(path, def_id)]
        use_env_cache = (
            None
            if ((path, def_id) in local_method_owner_tag or (path, def_id) in local_lambda_owner_fn)
            else meta_obj.get("initial_env_cache")
        )
        batch_res = _classify_offsets_in_conditional(
            meta_obj["full_text"],
            fn_b_start,
            missing,
            precomputed_spans=meta_obj["func_spans"],
            env_cache=use_env_cache,
        )
        for off, val in batch_res.items():
            cond_cache[(path, def_id, off)] = val

    fn_block_idx_cache: dict[tuple[str, int], _WifiBlockIndex] = {}

    def _get_fn_block_idx(fk: tuple[str, int]) -> _WifiBlockIndex | None:
        cached_bi = fn_block_idx_cache.get(fk)
        if cached_bi is not None:
            return cached_bi
        info_bi = span_info_by_key.get(fk)
        if info_bi is None:
            return None
        meta_bi, bs_bi, be_bi, _k_bi = info_bi
        ft_bi = meta_bi["full_text"]
        b_pos, b_spans, b_match = _build_nested_span_index(ft_bi, bs_bi, be_bi, "{", "}", strict_inside=True)
        p_match: dict[int, int] = {}
        p_stk_bi: list[int] = []
        for pos_bi in range(bs_bi, be_bi):
            ch_bi = ft_bi[pos_bi]
            if ch_bi == "(":
                p_stk_bi.append(pos_bi)
            elif ch_bi == ")" and p_stk_bi:
                p_match[p_stk_bi.pop()] = pos_bi
        res_bi = _make_wifi_block_index(ft_bi, bs_bi, be_bi, b_pos, b_spans, b_match, p_match)
        fn_block_idx_cache[fk] = res_bi
        return res_bi

    def _mark_direct_possible_stops(
        extra_starts_by_fn: dict[tuple[str, int], set[int]] | None = None,
        extra_stops_by_fn: dict[tuple[str, int], set[int]] | None = None,
    ) -> None:
        """Mark every statically reachable, non-dead, non-same-block-cancelled direct conditional Wi-Fi stop in
        non-isolated function spans (e.g., `if (digitalRead(4)) { esp_wifi_stop(); }` in `setup()` or `loop()`) with
        `possible_stop=True` so direct conditional stops obey the exact same reachability & restart-cancellation rules
        as helper calls."""
        offs_by_fk: dict[tuple[str, int], list[tuple[dict[str, Any], int]]] = {}
        for ev in wifi_stops:
            if not ev.get("conditional") or ev.get("possible_stop") or ev.get("scope") == "degraded":
                continue
            sid_e = int(ev.get("scope_id", 0))
            if sid_e <= 0:
                continue
            fk_e = (str(ev["file"]), sid_e)
            if fk_e in local_method_owner_tag or fk_e in local_lambda_owner_fn or fk_e not in span_info_by_key:
                continue
            offs_by_fk.setdefault(fk_e, []).append((ev, int(ev.get("offset", 0))))
        for fk_e, ev_pairs in offs_by_fk.items():
            _ensure_dead_classified(fk_e[0], fk_e[1], [o for _, o in ev_pairs])
            meta_e, bs_e, _be_e, _k_e = span_info_by_key[fk_e]
            fn_starts = set(direct_all_starts_by_fn.get(fk_e, ()))
            if extra_starts_by_fn and fk_e in extra_starts_by_fn:
                fn_starts.update(extra_starts_by_fn[fk_e])
            blk_bi = _get_fn_block_idx(fk_e) if fn_starts else None
            conv_starts_e: list[tuple[int, int]] = []
            if fn_starts:
                fn_stops_e = set(direct_all_stops_by_fn.get(fk_e, ()))
                if extra_stops_by_fn and fk_e in extra_stops_by_fn:
                    fn_stops_e.update(extra_stops_by_fn[fk_e])
                conv_starts_e = _get_all_convergent_chains(fk_e, fn_starts, sorted(fn_stops_e))
            for ev, off_e in ev_pairs:
                if dead_cache.get((fk_e[0], fk_e[1], off_e), False):
                    continue
                if fn_starts and _is_stop_cancelled_in_same_block(
                    meta_e["full_text"],
                    bs_e,
                    off_e,
                    fn_starts,
                    blk_bi,
                    precomputed_spans=meta_e.get("func_spans"),
                    env_cache=meta_e.get("initial_env_cache"),
                    convergent_start_merges=conv_starts_e,
                ):
                    continue
                ev["possible_stop"] = True

    def _ensure_dead_classified(path: str, def_id: int, offsets: list[int]) -> None:
        missing = [off for off in offsets if (path, def_id, off) not in dead_cache]
        if not missing:
            return
        meta_obj, fn_b_start, fn_b_end, _fn_kind = span_info_by_key[(path, def_id)]
        batch_d = _classify_offsets_statically_dead(meta_obj["full_text"], fn_b_start, fn_b_end, missing)
        for off, val in batch_d.items():
            dead_cache[(path, def_id, off)] = val

    def _get_convergent_chains(
        fk: tuple[str, int],
        target_offs: set[int] | frozenset[int],
        cancel_offs: list[int] | tuple[int, ...],
        *,
        include_nested: bool = False,
    ) -> list[tuple[int, int]]:
        if not target_offs or fk not in span_info_by_key:
            return []
        meta_obj, b_start, b_end, _kind = span_info_by_key[fk]
        if fk not in parsed_branch_cache:
            parsed_branch_cache[fk] = _parse_branch_structure_for_span(meta_obj["full_text"], b_start, b_end)
        parsed = parsed_branch_cache[fk]
        if parsed is None:
            return []
        return _find_convergent_branch_merges_for_span(
            meta_obj["full_text"], b_start, b_end, parsed, target_offs, cancel_offs, include_nested=include_nested
        )

    def _get_all_convergent_chains(
        fk: tuple[str, int],
        target_offs: set[int] | frozenset[int],
        cancel_offs: list[int] | tuple[int, ...],
    ) -> list[tuple[int, int]]:
        return _get_convergent_chains(fk, target_offs, cancel_offs, include_nested=True)

    def _get_uncond_convergent_merges(
        fk: tuple[str, int],
        target_offs: set[int] | frozenset[int],
        cancel_offs: list[int] | tuple[int, ...],
    ) -> list[int]:
        outermost = _get_convergent_chains(fk, target_offs, cancel_offs, include_nested=False)
        if not outermost:
            return []
        _ensure_calls_classified(fk[0], fk[1], [if_s for if_s, _ in outermost])
        return [m_e for if_s, m_e in outermost if not cond_cache[(fk[0], fk[1], if_s)]]

    def _emit_convergent_merges_for_fn(
        fk: tuple[str, int],
        merges: list[int],
        *,
        is_start: bool = False,
        possible_stop: bool = False,
    ) -> None:
        if not merges or fk not in span_info_by_key or fk in local_method_owner_tag or fk in local_lambda_owner_fn:
            return
        meta_obj, _b_start, _b_end, kind = span_info_by_key[fk]
        path_m = meta_obj["path"]
        line_offsets = meta_obj["line_offsets"]
        phys_map = meta_obj["phys_map"]
        existing_u = (
            set(direct_uncond_starts_by_fn.get(fk, ())) if is_start else direct_uncond_stops_by_fn.get(fk, set())
        )
        target_list = wifi_starts if is_start else wifi_stops
        if is_start:
            token_name = "branch_convergent_wifi_start"
        elif possible_stop:
            token_name = "branch_possible_wifi_stop"
        else:
            token_name = "branch_convergent_wifi_stop"
        emitted_m: set[int] = set()
        for merge_end in merges:
            if (not possible_stop and merge_end in existing_u) or merge_end in emitted_m:
                continue
            emitted_m.add(merge_end)
            ln_m, col_m = _offset_to_line_col(merge_end, line_offsets)
            phys_ln = phys_map[merge_end] if (phys_map is not None and 0 <= merge_end < len(phys_map)) else ln_m
            ev_m: dict[str, Any] = {
                "token": token_name,
                "file": path_m,
                "line": phys_ln,
                "col": col_m,
                "offset": merge_end,
                "scope": kind,
                "scope_id": fk[1],
                "conditional": bool(possible_stop),
            }
            if possible_stop:
                ev_m["possible_stop"] = True
            target_list.append(ev_m)

    # Preliminary depth-0 check (direct stops/starts + direct convergent branches) to determine whether Pass 0 /
    # Stage 1 / Stage 2 call resolution is needed (either a helper can stop/may-stop Wi-Fi, OR start Wi-Fi!).
    prelim_direct_merges: dict[tuple[str, int], list[int]] = {}
    prelim_helper_stops: set[str] = set()
    has_any_helper_wifi_activity = False
    for qual_name, fn_defs in defs_by_qual.items():
        short_name = qual_name.rsplit("::", 1)[-1]
        if short_name in _EXCLUDED_HELPER_CALLEES:
            continue
        if any(direct_all_starts_by_fn.get(fk) or direct_all_stops_by_fn.get(fk) for fk in fn_defs):
            has_any_helper_wifi_activity = True
        all_uncond_stop = True
        for fk in fn_defs:
            d_all = direct_all_stops_by_fn.get(fk)
            if not d_all:
                all_uncond_stop = False
                break
            d_starts = direct_all_starts_by_fn.get(fk, ())
            d_uncond = direct_uncond_stops_by_fn.get(fk, set())
            if d_uncond and not any(st > max(d_uncond) for st in d_starts):
                continue
            merges_p = _get_uncond_convergent_merges(fk, d_all, d_starts)
            prelim_direct_merges[fk] = merges_p
            if not (merges_p and not any(st > max(merges_p) for st in d_starts)):
                all_uncond_stop = False
                break
        if all_uncond_stop:
            prelim_helper_stops.add(qual_name)

    if not has_degraded_wifi_stop and not prelim_helper_stops and not has_any_helper_wifi_activity:
        # Fast path: zero helper stops/may-stops/starts -> emit direct convergent merges & direct reachable stops only!
        start_merges_by_fn: dict[tuple[str, int], set[int]] = {}
        for fk, d_all_w in direct_all_starts_by_fn.items():
            merges_w = _get_uncond_convergent_merges(fk, set(d_all_w), sorted(direct_all_stops_by_fn.get(fk, ())))
            start_merges_by_fn[fk] = set(merges_w)
            _emit_convergent_merges_for_fn(fk, merges_w, is_start=True)
        for fk, d_all in direct_all_stops_by_fn.items():
            merges_f = prelim_direct_merges.get(fk)
            if merges_f is None:
                merges_f = _get_uncond_convergent_merges(fk, d_all, direct_all_starts_by_fn.get(fk, ()))
            _emit_convergent_merges_for_fn(fk, merges_f, is_start=False)
            any_stop_m = _get_uncond_convergent_merges(fk, d_all, ())
            pos_stop_m = [m for m in any_stop_m if m not in set(merges_f) and m not in start_merges_by_fn.get(fk, set())]
            _emit_convergent_merges_for_fn(fk, pos_stop_m, is_start=False, possible_stop=True)
        _mark_direct_possible_stops()
        return

    stop_depth: dict[str, int] = {q: 0 for q in prelim_helper_stops}
    if has_degraded_wifi_stop or prelim_helper_stops:
        stop_depth[_DEGRADED_STOP_QUAL] = 0

    # Precompute excluded built-in Wi-Fi/ADC2 spans, O(log C) container indices, and O(log D) per-(name, scope)
    # lookup tables for namespace aliases, transitively resolved type aliases, concrete tag declarations,
    # and lazy O(V + E) reverse-reachability graphs for transitive `using namespace` & qualified lookups.
    excluded_starts_by_file: dict[str, list[int]] = {}
    excluded_spans_by_file: dict[str, list[tuple[int, int]]] = {}
    # Reverse `using namespace` graph: `target_ns_str -> [(src_path, u_off, src_ns_str)]` (includes `"<degraded>"`!).
    # Deduplicated per `(src_path, src_ns_str, target_ns_str)` keeping earliest `u_off` so repeated directives stay O(1)!
    rev_ns_using: dict[str, list[tuple[str, int, str]]] = {}
    rev_ns_using_seen: set[tuple[str, str, str]] = set()
    file_anon_using_raw: dict[str, dict[tuple[str, ...], list[tuple[int, int, int, str]]]] = {}
    file_ns_child_parents: dict[str, dict[str, set[tuple[str, ...]]]] = {}
    all_ns_child_parents: dict[str, set[tuple[str, ...]]] = {}
    # Incrementally maintained O(V + E) caches active BOTH during Pass 0b and Stage 2!
    _INF_OFF = 10**18
    bfs_steps: list[int] = [0]
    using_budget_exceeded: list[bool] = [False]
    ns_reach_cache: dict[tuple[str, str], dict[str, int]] = {}
    child_ns_reach_cache: dict[tuple[str, str, bool], dict[str, dict[tuple[str, ...], list[tuple[int, int]]]]] = {}
    # Inverted index: `node_ns_str -> set[("ns"|"child", path_k, key, shadow_flag)]` for O(1) incremental Pass 0b updates!
    node_to_reach_caches: dict[str, set[tuple[str, str, str, bool]]] = {}
    callee_using_reach_cache: dict[tuple[str, str, bool], dict[str, dict[str, list[tuple[int, int]]]]] = {}
    var_using_reach_cache: dict[tuple[str, str, bool], dict[str, dict[tuple[str, ...], list[tuple[int, int]]]]] = {}
    type_using_reach_cache: dict[tuple[str, str, bool], dict[str, dict[tuple[str, ...], list[tuple[int, int]]]]] = {}
    file_using_fn_decls_by_scope: dict[str, dict[tuple[str, tuple[str, ...]], tuple[list[int], list[str]]]] = {}
    file_using_fn_scopes_by_name: dict[str, dict[str, set[tuple[str, ...]]]] = {}
    # Keyed by `(name, s_path)` -> `(sorted_offs, values)` for O(log D) visibility lookups (zero O(N^2) sibling scans!)
    file_ns_aliases_by_scope: dict[str, dict[tuple[str, tuple[str, ...]], tuple[list[int], list[tuple[str, ...]]]]] = {}
    file_ns_alias_names: dict[str, set[str]] = {}
    file_degraded_alias_names: dict[str, set[str]] = {}
    file_type_aliases_by_scope: dict[
        str, dict[tuple[str, tuple[str, ...]], tuple[list[int], list[tuple[str, bool, tuple[str, ...]]]]]
    ] = {}
    file_type_alias_scopes_by_name: dict[str, dict[str, set[tuple[str, ...]]]] = {}
    file_tag_types_by_scope: dict[str, dict[tuple[str, tuple[str, ...]], list[int]]] = {}
    file_tag_type_scopes_by_name: dict[str, dict[str, set[tuple[str, ...]]]] = {}
    file_container_idx: dict[str, tuple[list[int], list[tuple[int, int, tuple[str, ...]]]]] = {}
    file_ns_first_offset: dict[str, dict[tuple[str, ...], int]] = {}
    file_outer_text: dict[str, str] = {}
    # Cross-file indexes keyed with source `path` so a file's OWN later declarations NEVER bypass offset order!
    # Secondary `*_by_name` buckets give strict O(1) lookup by unqualified short name (zero O(N^2) full-table scans!).
    qual_ns_aliases_by_q: dict[str, list[tuple[str, tuple[str, ...]]]] = {}
    all_ns_alias_names: set[str] = set()
    qual_type_aliases_by_q: dict[str, list[tuple[str, tuple[str, bool, tuple[str, ...]]]]] = {}
    qual_type_aliases_by_name: dict[str, dict[tuple[str, ...], list[tuple[str, tuple[str, bool, tuple[str, ...]]]]]] = {}
    qual_using_fn_by_q: dict[str, list[tuple[str, str]]] = {}
    qual_using_fn_by_name: dict[str, dict[str, list[tuple[str, str]]]] = {}
    type_source_files: dict[str, set[str]] = {}
    type_source_files_by_name: dict[str, dict[tuple[str, ...], set[str]]] = {}
    ns_source_files: dict[tuple[str, ...], set[str]] = {}
    declared_type_short_names: set[str] = set()
    for _lt_binds in local_tag_bindings_by_fn.values():
        for _lt_s, _lt_e, _lt_name, _lt_qual, _lt_g in _lt_binds:
            declared_type_short_names.add(_lt_name)
    for q_name, fn_defs in defs_by_qual.items():
        q_parts = tuple(q_name.split("::"))
        if len(q_parts) >= 2:
            t_short = q_parts[-2]
            t_ns_sc = q_parts[:-2]
            declared_type_short_names.add(t_short)
            t_q = "::".join(q_parts[:-1])
            for def_path, _def_id in fn_defs:
                s_tsf = type_source_files.setdefault(t_q, set())
                s_tsf.add(def_path)
                if t_ns_sc and "<anon>" not in t_ns_sc:
                    type_source_files_by_name.setdefault(t_short, {})[t_ns_sc] = s_tsf
                for k_p in range(1, len(q_parts)):
                    ns_source_files.setdefault(q_parts[:k_p], set()).add(def_path)

    def _fn_first_off(path_k: str, qual_name: str) -> int | None:
        if len(scan_metas) > 1:
            s_files = qual_source_files.get(qual_name)
            if s_files and any(f != path_k for f in s_files):
                return -1
        return qual_first_off_by_file.get(path_k, {}).get(qual_name)

    def _is_fn_visible_before(path_k: str, qual_name: str, cutoff_off: int) -> bool:
        # Arduino auto-prototypes global functions, whereas C++17/20 namespaced functions require prior declaration.
        if "::" not in qual_name:
            return True
        fo = _fn_first_off(path_k, qual_name)
        return fo is not None and fo < cutoff_off

    def _lookup_using_fn_in_scope(
        path_k: str, name: str, target_scope: tuple[str, ...], cutoff_off: int
    ) -> str | None:
        entry = file_using_fn_decls_by_scope.get(path_k, {}).get((name, target_scope))
        if entry is not None:
            offs, vals = entry
            idx_f = bisect.bisect_left(offs, cutoff_off) - 1
            if idx_f >= 0:
                return vals[idx_f]
        if len(scan_metas) > 1 and "<anon>" not in target_scope:
            q_k = "::".join(target_scope + (name,)) if target_scope else name
            for decl_path, fn_val in qual_using_fn_by_q.get(q_k, ()):
                if decl_path != path_k:
                    return fn_val
        return None

    def _get_ns_using_reach(path_k: str, target_ns_str: str) -> dict[str, int]:
        """Return `{src_ns_str: min_eff_off}` of all namespaces that transitively `using namespace` `target_ns_str`.
        Cached & incrementally maintained in O(V + E) both during Pass 0b and Stage 2."""
        ck = (path_k, target_ns_str)
        cached = ns_reach_cache.get(ck)
        if cached is not None:
            return cached
        if using_budget_exceeded[0]:
            return {target_ns_str: -1}
        reach: dict[str, int] = {target_ns_str: -1}
        tag = ("ns", path_k, target_ns_str, False)
        node_to_reach_caches.setdefault(target_ns_str, set()).add(tag)
        if target_ns_str in rev_ns_using:
            queue: list[tuple[str, int]] = [(target_ns_str, -1)]
            q_i = 0
            while q_i < len(queue):
                bfs_steps[0] += 1
                if bfs_steps[0] > _MAX_USING_BFS_STEPS:
                    using_budget_exceeded[0] = True
                    break
                cur_ns, cur_off = queue[q_i]
                q_i += 1
                if cur_off > reach.get(cur_ns, cur_off):
                    continue
                rev_edges = rev_ns_using.get(cur_ns, ())
                bfs_steps[0] += len(rev_edges)
                if bfs_steps[0] > _MAX_USING_BFS_STEPS:
                    using_budget_exceeded[0] = True
                    break
                for e_path, e_off, src_ns in rev_edges:
                    eff_e = e_off if e_path == path_k else -1
                    nxt_off = max(cur_off, eff_e)
                    prev = reach.get(src_ns)
                    if prev is None or nxt_off < prev:
                        reach[src_ns] = nxt_off
                        node_to_reach_caches.setdefault(src_ns, set()).add(tag)
                        queue.append((src_ns, nxt_off))
        ns_reach_cache[ck] = reach
        return reach

    def _scope_reaches_ns_before(
        path_k: str,
        cur_sc: tuple[str, ...],
        target_ns_str: str,
        cutoff_off: int,
        local_using_targets: dict[str, int] | None = None,
    ) -> bool:
        """Return True iff `cur_sc` (or active local `using namespace` targets) reaches `target_ns_str` before `cutoff_off`."""
        reach = _get_ns_using_reach(path_k, target_ns_str)
        if local_using_targets:
            for u_ns in local_using_targets:
                r_off = reach.get(u_ns)
                if r_off is not None and r_off < cutoff_off:
                    return True
        if "<anon>" in cur_sc:
            anon_map = file_anon_using_raw.get(path_k, {})
            for u_off, s_start, s_end, tgt_s in anon_map.get(cur_sc, ()):
                if u_off < cutoff_off and s_start <= cutoff_off < s_end:
                    r_off = reach.get(tgt_s)
                    if r_off is not None and max(u_off, r_off) < cutoff_off:
                        return True
        else:
            r_off = reach.get("::".join(cur_sc))
            if r_off is not None and r_off < cutoff_off:
                return True
        return False

    def _direct_child_ns_owner_off(path_k: str, ns_str: str, seg: str) -> int | None:
        """Return earliest offset in `path_k` (or -1 if cross-file) where named namespace `ns_str` directly declares
        child namespace or namespace alias `seg`, or None if `ns_str` has no direct `seg` declaration."""
        if not ns_str:
            return None
        p_sc = tuple(ns_str.split("::"))
        best: int | None = None
        cand_child = p_sc + (seg,)
        first_off = file_ns_first_offset.get(path_k, {}).get(cand_child)
        if first_off is not None:
            best = first_off
        if len(scan_metas) > 1:
            src_files = ns_source_files.get(cand_child)
            if src_files and any(f != path_k for f in src_files):
                return -1
        al_entry = file_ns_aliases_by_scope.get(path_k, {}).get((seg, p_sc))
        if al_entry is not None and al_entry[0]:
            a0 = al_entry[0][0]
            if best is None or a0 < best:
                best = a0
        if len(scan_metas) > 1:
            q_al = f"{ns_str}::{seg}"
            if any(dp != path_k for dp, _ in qual_ns_aliases_by_q.get(q_al, ())):
                return -1
        return best

    def _propagate_child_ns_queue(
        path_k: str,
        seg: str,
        reach: dict[str, dict[tuple[str, ...], list[tuple[int, int]]]],
        queue: list[tuple[str, tuple[str, ...], int, int]],
        tag: tuple[str, str, str, bool],
        *,
        shadow_intermediate: bool = True,
    ) -> None:
        """Propagate `(cand_target, start_off, block_off)` backward through `rev_ns_using`, clamping `block_off` at any
        intermediate named namespace that directly declares `seg` when `shadow_intermediate=True` (`[namespace.qual]`),
        preserving disjoint intervals without filling intermediate gaps."""
        q_i = 0
        while q_i < len(queue):
            bfs_steps[0] += 1
            if bfs_steps[0] > _MAX_USING_BFS_STEPS:
                using_budget_exceeded[0] = True
                break
            cur_ns, cand_t, cur_start, cur_block = queue[q_i]
            q_i += 1
            cur_bkt = reach.get(cur_ns)
            if cur_bkt is None:
                continue
            cur_ivs = cur_bkt.get(cand_t)
            if not cur_ivs or not any(es <= cur_start and eb >= cur_block for es, eb in cur_ivs):
                continue
            rev_edges = rev_ns_using.get(cur_ns, ())
            bfs_steps[0] += len(rev_edges)
            if bfs_steps[0] > _MAX_USING_BFS_STEPS:
                using_budget_exceeded[0] = True
                break
            for e_path, e_off, src_ns in rev_edges:
                eff_e = e_off if e_path == path_k else -1
                nxt_start = max(cur_start, eff_e)
                nxt_block = cur_block
                if shadow_intermediate and src_ns:
                    direct_off = _direct_child_ns_owner_off(path_k, src_ns, seg)
                    if direct_off is not None:
                        nxt_block = min(nxt_block, direct_off)
                if nxt_start >= nxt_block:
                    continue
                bkt = reach.setdefault(src_ns, {})
                changed, stored = _insert_reach_interval(bkt, cand_t, nxt_start, nxt_block)
                if changed and stored is not None:
                    node_to_reach_caches.setdefault(src_ns, set()).add(tag)
                    if src_ns in rev_ns_using:
                        queue.append((src_ns, cand_t, stored[0], stored[1]))

    def _get_child_ns_using_reach(
        path_k: str, seg: str, *, shadow_intermediate: bool = True
    ) -> dict[str, dict[tuple[str, ...], list[tuple[int, int]]]]:
        """Lazily compute `{ns_str: {cand_target_tuple: [(start_off, block_off), ...]}}` in O(V + E) for child namespace /
        alias `seg`, incrementally maintained during Pass 0b with exact disjoint intervals & `[namespace.qual]`/`[namespace.udir]`."""
        ck = (path_k, seg, shadow_intermediate)
        cached = child_ns_reach_cache.get(ck)
        if cached is not None:
            return cached
        if using_budget_exceeded[0]:
            return {}
        reach: dict[str, dict[tuple[str, ...], list[tuple[int, int]]]] = {}
        tag = ("child", path_k, seg, shadow_intermediate)
        parents = all_ns_child_parents.get(seg) if len(scan_metas) > 1 else file_ns_child_parents.get(path_k, {}).get(seg)
        if parents:
            queue: list[tuple[str, tuple[str, ...], int, int]] = []
            for p_sc in parents:
                if not p_sc:
                    continue
                p_str = "::".join(p_sc)
                cand_child = p_sc + (seg,)
                c_off: int | None = file_ns_first_offset.get(path_k, {}).get(cand_child)
                if len(scan_metas) > 1:
                    s_files = ns_source_files.get(cand_child)
                    if s_files and any(f != path_k for f in s_files):
                        c_off = -1
                if c_off is not None:
                    bkt_p = reach.setdefault(p_str, {})
                    changed_c, stored_c = _insert_reach_interval(bkt_p, cand_child, c_off, _INF_OFF)
                    if changed_c and stored_c is not None:
                        node_to_reach_caches.setdefault(p_str, set()).add(tag)
                        if p_str in rev_ns_using:
                            queue.append((p_str, cand_child, stored_c[0], stored_c[1]))
                al_entry = file_ns_aliases_by_scope.get(path_k, {}).get((seg, p_sc))
                if al_entry is not None:
                    for a_off_i, a_val_i in zip(al_entry[0], al_entry[1]):
                        bkt_p = reach.setdefault(p_str, {})
                        changed_a, stored_a = _insert_reach_interval(bkt_p, a_val_i, a_off_i, _INF_OFF)
                        if changed_a and stored_a is not None:
                            node_to_reach_caches.setdefault(p_str, set()).add(tag)
                            if p_str in rev_ns_using:
                                queue.append((p_str, a_val_i, stored_a[0], stored_a[1]))
                if len(scan_metas) > 1:
                    q_al = "::".join(p_sc + (seg,))
                    for decl_p, a_val_i in qual_ns_aliases_by_q.get(q_al, ()):
                        if decl_p == path_k:
                            continue
                        bkt_p = reach.setdefault(p_str, {})
                        changed_a, stored_a = _insert_reach_interval(bkt_p, a_val_i, -1, _INF_OFF)
                        if changed_a and stored_a is not None:
                            node_to_reach_caches.setdefault(p_str, set()).add(tag)
                            if p_str in rev_ns_using:
                                queue.append((p_str, a_val_i, stored_a[0], stored_a[1]))
            if queue:
                _propagate_child_ns_queue(path_k, seg, reach, queue, tag, shadow_intermediate=shadow_intermediate)
        child_ns_reach_cache[ck] = reach
        return reach

    def _on_pass0b_new_using_edge(edge_path: str, edge_off: int, src_ns: str, tgt_ns: str) -> None:
        """Incrementally propagate a newly-added `rev_ns_using` edge into any already-cached reachability tables,
        strictly decrementing `bfs_steps` and capping work cleanly under `_MAX_USING_BFS_STEPS`."""
        if using_budget_exceeded[0]:
            return
        affected = node_to_reach_caches.get(tgt_ns)
        if not affected:
            return
        for kind_c, c_path, c_key, c_shadow in list(affected):
            bfs_steps[0] += 1
            if bfs_steps[0] > _MAX_USING_BFS_STEPS:
                using_budget_exceeded[0] = True
                node_to_reach_caches.clear()
                return
            eff_e = edge_off if edge_path == c_path else -1
            if kind_c == "ns":
                reach_ns = ns_reach_cache.get((c_path, c_key))
                if reach_ns is None:
                    continue
                cur_off = reach_ns.get(tgt_ns)
                if cur_off is None:
                    continue
                nxt_off = max(cur_off, eff_e)
                prev = reach_ns.get(src_ns)
                if prev is None or nxt_off < prev:
                    tag = ("ns", c_path, c_key, False)
                    reach_ns[src_ns] = nxt_off
                    node_to_reach_caches.setdefault(src_ns, set()).add(tag)
                    q_inc: list[tuple[str, int]] = [(src_ns, nxt_off)]
                    qi = 0
                    while qi < len(q_inc):
                        bfs_steps[0] += 1
                        if bfs_steps[0] > _MAX_USING_BFS_STEPS:
                            using_budget_exceeded[0] = True
                            node_to_reach_caches.clear()
                            return
                        cn, co = q_inc[qi]
                        qi += 1
                        if co > reach_ns.get(cn, co):
                            continue
                        rev_edges = rev_ns_using.get(cn, ())
                        bfs_steps[0] += len(rev_edges)
                        if bfs_steps[0] > _MAX_USING_BFS_STEPS:
                            using_budget_exceeded[0] = True
                            node_to_reach_caches.clear()
                            return
                        for ep, eo, sn in rev_edges:
                            ee = eo if ep == c_path else -1
                            no = max(co, ee)
                            pv = reach_ns.get(sn)
                            if pv is None or no < pv:
                                reach_ns[sn] = no
                                node_to_reach_caches.setdefault(sn, set()).add(tag)
                                q_inc.append((sn, no))
            else:
                reach_ch = child_ns_reach_cache.get((c_path, c_key, c_shadow))
                if reach_ch is None:
                    continue
                tgt_bkt = reach_ch.get(tgt_ns)
                if not tgt_bkt:
                    continue
                tag = ("child", c_path, c_key, c_shadow)
                direct_off = _direct_child_ns_owner_off(c_path, src_ns, c_key) if (c_shadow and src_ns) else None
                q_ch: list[tuple[str, tuple[str, ...], int, int]] = []
                for cand_t, ivs_t in list(tgt_bkt.items()):
                    for c_start, c_block in ivs_t:
                        nxt_start = max(c_start, eff_e)
                        nxt_block = min(c_block, direct_off) if direct_off is not None else c_block
                        if nxt_start >= nxt_block:
                            continue
                        bkt = reach_ch.setdefault(src_ns, {})
                        changed, stored = _insert_reach_interval(bkt, cand_t, nxt_start, nxt_block)
                        if changed and stored is not None:
                            node_to_reach_caches.setdefault(src_ns, set()).add(tag)
                            if src_ns in rev_ns_using:
                                q_ch.append((src_ns, cand_t, stored[0], stored[1]))
                if q_ch:
                    _propagate_child_ns_queue(c_path, c_key, reach_ch, q_ch, tag, shadow_intermediate=c_shadow)
                    if using_budget_exceeded[0]:
                        node_to_reach_caches.clear()
                        return

    def _lookup_using_imported_ns_segment(
        path_k: str,
        cur_sc: tuple[str, ...],
        seg: str,
        outer_cutoff: int,
        local_using_targets: dict[str, int] | None = None,
        *,
        shadow_intermediate: bool = True,
    ) -> tuple[str, ...] | None:
        """Look up child namespace or namespace alias `seg` inside namespaces visible in `cur_sc` via `using namespace`.
        Uses an exact O(1) shared-parent shortcut via `_get_ns_using_reach(path_k, p_str)` when only one namespace
        declares `seg` (zero per-`seg` BFS across 256+ distinct sub-namespaces!), falling back to full interval-shadowed
        `_get_child_ns_using_reach` when multiple namespaces declare `seg`."""
        parents = all_ns_child_parents.get(seg) if len(scan_metas) > 1 else file_ns_child_parents.get(path_k, {}).get(seg)
        if not parents:
            return None
        if len(parents) == 1:
            (p_sc,) = parents
            if not p_sc:
                return None
            cand_single: tuple[str, ...] | None = _lookup_ns_alias_in_scope(path_k, seg, outer_cutoff, p_sc)
            if cand_single is None:
                cand_ch = p_sc + (seg,)
                if _is_ns_path_visible_before(path_k, cand_ch, outer_cutoff):
                    cand_single = cand_ch
            if cand_single is None:
                return None
            if _scope_reaches_ns_before(path_k, cur_sc, "::".join(p_sc), outer_cutoff, local_using_targets):
                return cand_single
            if using_budget_exceeded[0]:
                return _DEGRADED_NS_SENTINEL
            return None
        reach = _get_child_ns_using_reach(path_k, seg, shadow_intermediate=shadow_intermediate)
        if not reach:
            return _DEGRADED_NS_SENTINEL if using_budget_exceeded[0] else None
        matches: list[tuple[str, ...]] = []

        def _collect_from_ns(ns_s: str, min_edge_off: int = -1) -> bool:
            bkt = reach.get(ns_s)
            if not bkt:
                return False
            for cand_t, ivs_t in bkt.items():
                if _is_off_in_intervals(ivs_t, outer_cutoff, min_edge_off):
                    if cand_t not in matches:
                        matches.append(cand_t)
                        if len(matches) >= 2:
                            return True
            return False

        if local_using_targets:
            for u_ns in local_using_targets:
                if _collect_from_ns(u_ns):
                    return None
        if "<anon>" in cur_sc:
            anon_map = file_anon_using_raw.get(path_k, {})
            for u_off, s_start, s_end, tgt_s in anon_map.get(cur_sc, ()):
                if u_off < outer_cutoff and s_start <= outer_cutoff < s_end:
                    if _collect_from_ns(tgt_s, u_off):
                        return None
        else:
            if _collect_from_ns("::".join(cur_sc)):
                return None
        if len(matches) == 1:
            return matches[0]
        if not matches and using_budget_exceeded[0]:
            return _DEGRADED_NS_SENTINEL
        return None

    def _lookup_ns_alias_in_scope(
        path_k: str, name: str, at_off: int, target_scope: tuple[str, ...]
    ) -> tuple[str, ...] | None:
        entry = file_ns_aliases_by_scope.get(path_k, {}).get((name, target_scope))
        if entry is not None:
            offs, vals = entry
            idx_a = bisect.bisect_left(offs, at_off) - 1
            if idx_a >= 0:
                return vals[idx_a]
        if len(scan_metas) > 1 and "<anon>" not in target_scope:
            q_k = "::".join(target_scope + (name,)) if target_scope else name
            for decl_path, alias_val in qual_ns_aliases_by_q.get(q_k, ()):
                if decl_path != path_k:
                    return alias_val
        return None

    def _lookup_type_alias_in_scope(
        path_k: str, name: str, at_off: int, target_scope: tuple[str, ...]
    ) -> tuple[str, bool, tuple[str, ...]] | None:
        entry = file_type_aliases_by_scope.get(path_k, {}).get((name, target_scope))
        if entry is not None:
            offs, vals = entry
            idx_t = bisect.bisect_left(offs, at_off) - 1
            if idx_t >= 0:
                return vals[idx_t]
        if len(scan_metas) > 1 and "<anon>" not in target_scope:
            q_k = "::".join(target_scope + (name,)) if target_scope else name
            for decl_path, resolved_val in qual_type_aliases_by_q.get(q_k, ()):
                if decl_path != path_k:
                    return resolved_val
        return None

    def _has_concrete_type_in_scope(
        path_k: str, name: str, at_off: int, target_scope: tuple[str, ...]
    ) -> bool:
        offs = file_tag_types_by_scope.get(path_k, {}).get((name, target_scope))
        if offs is not None and bisect.bisect_left(offs, at_off) > 0:
            return True
        if len(scan_metas) > 1:
            q_full = "::".join(target_scope + (name,)) if target_scope else name
            src_files = type_source_files.get(q_full)
            if src_files and any(f != path_k for f in src_files):
                return True
        return False

    def _is_ns_path_visible_before(path_k: str, cand_sc: tuple[str, ...], outer_cutoff: int) -> bool:
        """Return True iff namespace path `cand_sc` was already declared strictly before `outer_cutoff` in `path_k`
        (or exists in a DIFFERENT scanned file in multi-file projects), so same-file later namespaces never hijack earlier aliases."""
        if not cand_sc:
            return True
        first_off = file_ns_first_offset.get(path_k, {}).get(cand_sc)
        if first_off is not None and first_off < outer_cutoff:
            return True
        if len(scan_metas) > 1:
            src_files = ns_source_files.get(cand_sc)
            if src_files and any(f != path_k for f in src_files):
                return True
        return False

    def _expand_ns_chain_from_base(
        path_k: str,
        base_scope: tuple[str, ...],
        segs: tuple[str, ...],
        at_off: int,
        outer_cutoff: int,
        *,
        allow_local_first: bool = False,
        local_ns_lookup: dict[str, list[tuple[int, tuple[str, ...]]]] | None = None,
        local_using_targets: dict[str, int] | None = None,
        first_seg_is_qualified: bool = False,
    ) -> tuple[str, ...] | None:
        """Resolve a multi-segment namespace chain `segs` starting from `base_scope` in O(len(segs)), returning
        `_DEGRADED_NS_SENTINEL` when depth exceeds `_MAX_CONTAINER_DEPTH` and consulting active `using namespace`
        imports whenever a segment is not directly declared inside `cur_list`."""
        if base_scope == _DEGRADED_NS_SENTINEL or segs == _DEGRADED_NS_SENTINEL:
            return _DEGRADED_NS_SENTINEL
        if len(base_scope) + len(segs) > _MAX_CONTAINER_DEPTH:
            return _DEGRADED_NS_SENTINEL
        alias_names_in_file = all_ns_alias_names if len(scan_metas) > 1 else file_ns_alias_names.get(path_k)
        cur_list: list[str] = list(base_scope)
        for idx_s, seg in enumerate(segs):
            if seg == "<degraded>":
                return _DEGRADED_NS_SENTINEL
            if idx_s == 0 and allow_local_first and local_ns_lookup is not None:
                l_stk = local_ns_lookup.get(seg)
                if l_stk:
                    while l_stk and l_stk[-1][0] <= at_off:
                        l_stk.pop()
                    if l_stk:
                        if l_stk[-1][1] == _DEGRADED_NS_SENTINEL:
                            return _DEGRADED_NS_SENTINEL
                        cur_list = list(l_stk[-1][1])
                        if len(cur_list) > _MAX_CONTAINER_DEPTH:
                            return _DEGRADED_NS_SENTINEL
                        continue
            cur_tup = tuple(cur_list)
            if alias_names_in_file and seg in alias_names_in_file:
                alias_sc = _lookup_ns_alias_in_scope(path_k, seg, outer_cutoff, cur_tup)
                if alias_sc is not None:
                    if alias_sc == _DEGRADED_NS_SENTINEL:
                        return _DEGRADED_NS_SENTINEL
                    cur_list = list(alias_sc)
                    if len(cur_list) > _MAX_CONTAINER_DEPTH:
                        return _DEGRADED_NS_SENTINEL
                    continue
            next_direct = cur_tup + (seg,)
            if not _is_ns_path_visible_before(path_k, next_direct, outer_cutoff):
                eff_local_u = local_using_targets if (idx_s == 0 and allow_local_first) else None
                imported_sc = _lookup_using_imported_ns_segment(
                    path_k,
                    cur_tup,
                    seg,
                    outer_cutoff,
                    eff_local_u,
                    shadow_intermediate=(idx_s > 0 or first_seg_is_qualified),
                )
                if imported_sc is not None:
                    if imported_sc == _DEGRADED_NS_SENTINEL:
                        return _DEGRADED_NS_SENTINEL
                    cur_list = list(imported_sc)
                    if len(cur_list) > _MAX_CONTAINER_DEPTH:
                        return _DEGRADED_NS_SENTINEL
                    continue
                # If `cur_tup` (or active local `using namespace`) reaches a depth-truncated `<degraded>` namespace,
                # an unresolved sub-namespace `seg` could have been imported through that truncated path!
                if ("<degraded>" in rev_ns_using or (eff_local_u and "<degraded>" in eff_local_u)) and _scope_reaches_ns_before(
                    path_k, cur_tup, "<degraded>", outer_cutoff, eff_local_u
                ):
                    return _DEGRADED_NS_SENTINEL
            cur_list.append(seg)
            if len(cur_list) > _MAX_CONTAINER_DEPTH:
                return _DEGRADED_NS_SENTINEL
        return tuple(cur_list)

    def _resolve_ns_alias_target(
        path_k: str,
        t_segs: tuple[str, ...],
        t_is_global: bool,
        at_off: int,
        outer_cutoff: int,
        cur_scope: tuple[str, ...],
        *,
        allow_local_first: bool = False,
        local_ns_lookup: dict[str, list[tuple[int, tuple[str, ...]]]] | None = None,
        local_using_targets: dict[str, int] | None = None,
    ) -> tuple[str, ...] | None:
        """Resolve the RHS of `namespace Alias = [::]A::B;` or `using namespace [::]A::B;` to a canonical namespace
        path tuple visible at `outer_cutoff` (returning `_DEGRADED_NS_SENTINEL` on depth-cap truncation)."""
        if t_segs == _DEGRADED_NS_SENTINEL or len(t_segs) > _MAX_CONTAINER_DEPTH:
            return _DEGRADED_NS_SENTINEL
        if t_is_global:
            return _expand_ns_chain_from_base(
                path_k, (), t_segs, at_off, outer_cutoff, allow_local_first=False, first_seg_is_qualified=True
            )
        for k_ns in range(len(cur_scope), -1, -1):
            base_sc = cur_scope[:k_ns]
            cand_sc = _expand_ns_chain_from_base(
                path_k,
                base_sc,
                t_segs,
                at_off,
                outer_cutoff,
                allow_local_first=(allow_local_first and k_ns == len(cur_scope)),
                local_ns_lookup=local_ns_lookup,
                local_using_targets=local_using_targets,
            )
            if cand_sc is None:
                continue
            if cand_sc == _DEGRADED_NS_SENTINEL:
                return _DEGRADED_NS_SENTINEL
            if _is_ns_path_visible_before(path_k, cand_sc, outer_cutoff) or k_ns == 0:
                return cand_sc
        return None

    def _get_type_using_reach(
        path_k: str, type_name: str, *, shadow_intermediate: bool = True
    ) -> dict[str, dict[tuple[str, ...], list[tuple[int, int]]]]:
        """Lazily compute `{ns_str: {decl_scope: [(start_off, block_off), ...]}}` for qualified type lookup
        (`Bus::Radio` / `using Bus::Radio;` when `Bus` imports `Core::Radio` via `using namespace Core;`)."""
        ck = (path_k, type_name, shadow_intermediate)
        cached = type_using_reach_cache.get(ck)
        if cached is not None:
            return cached
        if using_budget_exceeded[0]:
            return {}
        reach: dict[str, dict[tuple[str, ...], list[tuple[int, int]]]] = {}
        queue: list[tuple[str, tuple[str, ...], int, int]] = []
        direct_type_first_off: dict[str, int] = {}

        def _seed_type_scope(sc_t: tuple[str, ...], first_o: int) -> None:
            if not sc_t or "<anon>" in sc_t:
                return
            sc_s = "::".join(sc_t)
            prev_d = direct_type_first_off.get(sc_s)
            if prev_d is None or first_o < prev_d:
                direct_type_first_off[sc_s] = first_o
            bkt_s = reach.setdefault(sc_s, {})
            changed_s, stored_s = _insert_reach_interval(bkt_s, sc_t, first_o, _INF_OFF)
            if changed_s and stored_s is not None and sc_s in rev_ns_using:
                queue.append((sc_s, sc_t, stored_s[0], stored_s[1]))

        tag_map_f = file_tag_types_by_scope.get(path_k, {})
        for sc_t in file_tag_type_scopes_by_name.get(path_k, {}).get(type_name, ()):
            offs = tag_map_f.get((type_name, sc_t))
            if offs:
                _seed_type_scope(sc_t, offs[0])
        ta_map_f = file_type_aliases_by_scope.get(path_k, {})
        for sc_t in file_type_alias_scopes_by_name.get(path_k, {}).get(type_name, ()):
            ta_e = ta_map_f.get((type_name, sc_t))
            if ta_e and ta_e[0]:
                _seed_type_scope(sc_t, ta_e[0][0])
        if len(scan_metas) > 1:
            for sc_t, s_files in type_source_files_by_name.get(type_name, {}).items():
                if any(f != path_k for f in s_files):
                    _seed_type_scope(sc_t, -1)
            for sc_t, entries_a in qual_type_aliases_by_name.get(type_name, {}).items():
                if any(dp != path_k for dp, _ in entries_a):
                    _seed_type_scope(sc_t, -1)

        q_i = 0
        while q_i < len(queue):
            bfs_steps[0] += 1
            if bfs_steps[0] > _MAX_USING_BFS_STEPS:
                using_budget_exceeded[0] = True
                break
            cur_ns, decl_sc, cur_start, cur_block = queue[q_i]
            q_i += 1
            cur_bkt = reach.get(cur_ns)
            if cur_bkt is None:
                continue
            cur_ivs = cur_bkt.get(decl_sc)
            if not cur_ivs or not any(es <= cur_start and eb >= cur_block for es, eb in cur_ivs):
                continue
            rev_edges = rev_ns_using.get(cur_ns, ())
            bfs_steps[0] += len(rev_edges)
            if bfs_steps[0] > _MAX_USING_BFS_STEPS:
                using_budget_exceeded[0] = True
                break
            for e_path, e_off, src_ns in rev_edges:
                eff_e = e_off if e_path == path_k else -1
                nxt_start = max(cur_start, eff_e)
                nxt_block = cur_block
                if shadow_intermediate and src_ns:
                    d_off = direct_type_first_off.get(src_ns)
                    if d_off is not None and decl_sc != tuple(src_ns.split("::")):
                        nxt_block = min(nxt_block, d_off)
                if nxt_start >= nxt_block:
                    continue
                bkt = reach.setdefault(src_ns, {})
                changed, stored = _insert_reach_interval(bkt, decl_sc, nxt_start, nxt_block)
                if changed and stored is not None and src_ns in rev_ns_using:
                    queue.append((src_ns, decl_sc, stored[0], stored[1]))
        type_using_reach_cache[ck] = reach
        return reach

    def _lookup_qualified_type_in_ns(
        path_k: str,
        target_ns: tuple[str, ...],
        type_name: str,
        cutoff_off: int,
    ) -> tuple[str, bool, tuple[str, ...]] | None:
        """ISO C++17/20 `[namespace.qual]` type lookup inside `target_ns` (direct alias/tag first, else transitive
        `using namespace` inside `target_ns` with intermediate shadowing, ambiguity rejection, and degraded fallback)."""
        alias_hit = _lookup_type_alias_in_scope(path_k, type_name, cutoff_off, target_ns)
        if alias_hit is not None:
            return alias_hit
        if _has_concrete_type_in_scope(path_k, type_name, cutoff_off, target_ns):
            return "::".join(target_ns + (type_name,)), True, ()
        if "<anon>" not in target_ns:
            ns_str = "::".join(target_ns)
            reach = _get_type_using_reach(path_k, type_name, shadow_intermediate=True)
            bkt = reach.get(ns_str)
            if bkt:
                hits = [sc_t for sc_t, ivs_t in bkt.items() if _is_off_in_intervals(ivs_t, cutoff_off)]
                if len(hits) >= 2:
                    return None
                if len(hits) == 1:
                    sub_alias = _lookup_type_alias_in_scope(path_k, type_name, cutoff_off, hits[0])
                    if sub_alias is not None:
                        return sub_alias
                    return "::".join(hits[0] + (type_name,)), True, ()
            if _DEGRADED_STOP_QUAL in stop_depth and (
                using_budget_exceeded[0]
                or ("<degraded>" in rev_ns_using and _scope_reaches_ns_before(path_k, target_ns, "<degraded>", cutoff_off))
            ):
                return _DEGRADED_STOP_QUAL, True, ()
        return None

    def _resolve_type_expr_once(
        path_k: str,
        raw_type: str,
        raw_global: bool,
        at_off: int,
        outer_cutoff: int,
        scope_path: tuple[str, ...],
        local_ns_lookup: dict[str, list[tuple[int, tuple[str, ...]]]] | None = None,
        local_ta_lookup: dict[str, list[tuple[int, str, bool, tuple[str, ...]]]] | None = None,
        local_using_targets: dict[str, int] | None = None,
    ) -> tuple[str, bool, tuple[str, ...]]:
        """Resolve a type reference AT its declaration offset using lexical innermost-out lookup across BOTH
        concrete `struct`/`class`/`union` declarations and already-resolved type aliases, including multi-segment
        qualified paths (`Drivers::Model`, `Device::Alias::Model`, `::Alias::Model`, transitive `Bus::Radio`)."""
        cur_scope = () if raw_global else scope_path

        # 1. Unqualified type name (`Model`, `Receiver`, `Impl`): ISO C++ `[namespace.udir]` per-scope lookup!
        #    Direct local bindings win first; then walk `cur_scope` innermost-out merging direct declarations
        #    and `using namespace` imports landing at level `k` before ever moving to outer level `k - 1`.
        if not raw_global and "::" not in raw_type:
            if local_ta_lookup is not None:
                t_stk = local_ta_lookup.get(raw_type)
                if t_stk:
                    while t_stk and t_stk[-1][0] <= at_off:
                        t_stk.pop()
                    if t_stk:
                        _end, r_t, r_g, r_sc = t_stk[-1]
                        return r_t, r_g, r_sc

            imp_types_by_k: dict[int, list[tuple[str, ...]]] = {}
            if local_using_targets or rev_ns_using or file_anon_using_raw.get(path_k):
                reach_t = _get_type_using_reach(path_k, raw_type, shadow_intermediate=False)
                if reach_t:
                    def _add_imp_type_at(ns_s: str, u_depth: int, min_edge_off: int = -1) -> None:
                        bkt_t = reach_t.get(ns_s)
                        if not bkt_t:
                            return
                        for decl_sc, ivs_t in bkt_t.items():
                            if _is_off_in_intervals(ivs_t, outer_cutoff, min_edge_off):
                                land_k = min(u_depth, _lca_scope_len(cur_scope, decl_sc))
                                lst_k = imp_types_by_k.setdefault(land_k, [])
                                if decl_sc not in lst_k:
                                    lst_k.append(decl_sc)

                    if local_using_targets:
                        loc_d = len(cur_scope)
                        if len(reach_t) < len(local_using_targets):
                            for ns_k_r in reach_t:
                                if ns_k_r in local_using_targets:
                                    _add_imp_type_at(ns_k_r, loc_d)
                        else:
                            for u_ns in local_using_targets:
                                _add_imp_type_at(u_ns, loc_d)
                    anon_map_t = file_anon_using_raw.get(path_k, {})
                    for k_u in range(len(cur_scope), -1, -1):
                        sc_u = cur_scope[:k_u]
                        if "<anon>" in sc_u:
                            for u_off, s_start, s_end, tgt_s in anon_map_t.get(sc_u, ()):
                                if u_off < outer_cutoff and s_start <= outer_cutoff < s_end:
                                    _add_imp_type_at(tgt_s, k_u, u_off)
                        else:
                            _add_imp_type_at("::".join(sc_u), k_u)

            for k in range(len(cur_scope), -1, -1):
                cand_sc = cur_scope[:k]
                level_t_hits: list[tuple[str, bool, tuple[str, ...]]] = []
                level_t_scopes: set[tuple[str, ...]] = set()
                alias_hit = _lookup_type_alias_in_scope(path_k, raw_type, outer_cutoff, cand_sc)
                if alias_hit is not None:
                    level_t_hits.append(alias_hit)
                    level_t_scopes.add(cand_sc)
                elif _has_concrete_type_in_scope(path_k, raw_type, outer_cutoff, cand_sc):
                    level_t_hits.append((raw_type, False, cand_sc))
                    level_t_scopes.add(cand_sc)
                for decl_sc in imp_types_by_k.get(k, ()):
                    if decl_sc in level_t_scopes:
                        continue
                    level_t_scopes.add(decl_sc)
                    sub_alias = _lookup_type_alias_in_scope(path_k, raw_type, outer_cutoff, decl_sc)
                    if sub_alias is not None:
                        level_t_hits.append(sub_alias)
                    else:
                        level_t_hits.append(("::".join(decl_sc + (raw_type,)), True, ()))
                if len(level_t_hits) >= 2:
                    return raw_type, False, cur_scope
                if len(level_t_hits) == 1:
                    return level_t_hits[0]

            if _DEGRADED_STOP_QUAL in stop_depth and (local_using_targets or rev_ns_using or file_anon_using_raw.get(path_k)):
                outer_deg_t = ("<degraded>" in rev_ns_using or bool(file_anon_using_raw.get(path_k))) and any(
                    _scope_reaches_ns_before(path_k, cur_scope[:k_u], "<degraded>", outer_cutoff)
                    for k_u in range(len(cur_scope), -1, -1)
                )
                if (
                    using_budget_exceeded[0]
                    or (local_using_targets is not None and "<degraded>" in local_using_targets)
                    or outer_deg_t
                ):
                    return _DEGRADED_STOP_QUAL, True, ()
            return raw_type, False, cur_scope

        # 2. Global-rooted or qualified type name (`::Alias`, `::Alias::Model`, `Drivers::Model`, `Device::Receiver`)
        q_parts = tuple(raw_type.split("::"))
        ns_segs = q_parts[:-1]
        leaf = q_parts[-1]
        if raw_global:
            target_ns = _expand_ns_chain_from_base(
                path_k, (), ns_segs, at_off, outer_cutoff, allow_local_first=False, first_seg_is_qualified=True
            )
            if target_ns == _DEGRADED_NS_SENTINEL:
                return (_DEGRADED_STOP_QUAL, True, ()) if _DEGRADED_STOP_QUAL in stop_depth else (raw_type, True, ())
            if target_ns is None:
                return raw_type, True, ()
            q_hit = _lookup_qualified_type_in_ns(path_k, target_ns, leaf, outer_cutoff)
            if q_hit is not None:
                return q_hit
            return "::".join(target_ns + (leaf,)), True, ()

        # Relative qualified type: walk enclosing scopes innermost-out, checking direct types, aliases & transitive imports!
        saw_deg_t = False
        for k in range(len(cur_scope), -1, -1):
            base_sc = cur_scope[:k]
            target_ns = _expand_ns_chain_from_base(
                path_k,
                base_sc,
                ns_segs,
                at_off,
                outer_cutoff,
                allow_local_first=(local_ns_lookup is not None and k == len(cur_scope)),
                local_ns_lookup=local_ns_lookup,
                local_using_targets=local_using_targets if k == len(cur_scope) else None,
            )
            if target_ns == _DEGRADED_NS_SENTINEL:
                saw_deg_t = True
                continue
            if target_ns is None:
                continue
            q_hit = _lookup_qualified_type_in_ns(path_k, target_ns, leaf, outer_cutoff)
            if q_hit is not None:
                return q_hit
        if saw_deg_t and _DEGRADED_STOP_QUAL in stop_depth:
            return _DEGRADED_STOP_QUAL, True, ()
        return raw_type, False, cur_scope

    # Pass 0a: Collect container spans, tag declarations, and raw directives across ALL files first so
    # cross-file source maps (`ns_source_files`, `type_source_files`) are complete while keeping each file's own
    # declaration-order offsets strictly isolated.
    raw_file_directives: list[
        tuple[
            str,
            list[tuple[int, int, tuple[str, ...], int, bool, tuple[str, ...]]],
            list[tuple[int, int, tuple[str, ...], int, str, bool, tuple[str, ...]]],
            list[tuple[int, int, tuple[str, ...], int, str, str, bool]],
            list[tuple[int, int, tuple[str, ...], int, bool, tuple[str, ...], str]],
        ]
    ] = []
    ns_fn_short_names: set[str] = {s_n for s_n, qs in short_to_quals.items() if any("::" in q for q in qs)}
    for meta in scan_metas:
        path = meta["path"]
        ft = meta["full_text"]
        for tm in _TAG_CONTAINER_NAME_RE.finditer(ft):
            declared_type_short_names.add(tm.group(1))
        for um in _USING_TYPE_ALIAS_RE.finditer(ft):
            declared_type_short_names.add(um.group(1))
        for tdm in _TYPEDEF_TYPE_ALIAS_RE.finditer(ft):
            pair = _extract_typedef_alias_pair(tdm.group(1))
            if pair is not None:
                declared_type_short_names.add(pair[0])
        excl: list[tuple[int, int]] = []
        for pat in (_WIFI_ACTIVE_RE, _WIFI_STOP_RE, _ANALOG_READ_RE, _ADC2_GET_RAW_RE):
            for m in pat.finditer(ft):
                excl.append((m.start(), m.end()))
        excl.sort(key=lambda item: item[0])
        merged_excl: list[tuple[int, int]] = []
        for lo, hi in excl:
            if merged_excl and lo <= merged_excl[-1][1]:
                merged_excl[-1] = (merged_excl[-1][0], max(merged_excl[-1][1], hi))
            else:
                merged_excl.append((lo, hi))
        excluded_spans_by_file[path] = merged_excl
        excluded_starts_by_file[path] = [lo for lo, _ in merged_excl]
        outer_masked = _mask_spans_with_spaces(ft, meta["func_spans"])
        file_outer_text[path] = outer_masked
        u_dirs, a_dirs, ta_dirs, tag_decls, ns_spans, c_idx, ud_dirs = _collect_scoped_outer_directives(
            outer_masked, anon_tag_prefix=path
        )
        for _ts_a, _te_a, _sp_a, _off_a, a_name_ta, _tgt_a, _g_a in ta_dirs:
            declared_type_short_names.add(a_name_ta)
        file_container_idx[path] = c_idx
        c_pos_0, c_vals_0 = c_idx
        root_c_0: tuple[int, int, tuple[str, ...]] = (0, len(outer_masked), ())
        # Record earliest forward prototype offsets of known namespaced functions (strictly rejecting initializer calls like `int boot = off();`)
        if ns_fn_short_names:
            fn_first_f = qual_first_off_by_file.setdefault(path, {})
            for pm in _FUNC_CALL_SITE_RE.finditer(outer_masked):
                pname = pm.group(1)
                if pname not in ns_fn_short_names:
                    continue
                p_off = pm.start(1)
                if not _is_outer_func_prototype_at(outer_masked, p_off, pm.end() - 1):
                    continue
                _ps, _pe, p_sc = _lookup_container_span(p_off, c_pos_0, c_vals_0, root_c_0)
                if p_sc and "<anon>" not in p_sc:
                    cand_pq = "::".join(p_sc + (pname,))
                    if cand_pq in defs_by_qual:
                        prev_po = fn_first_f.get(cand_pq)
                        if prev_po is None or p_off < prev_po:
                            fn_first_f[cand_pq] = p_off
        ns_first_off: dict[tuple[str, ...], int] = {}
        child_parents_f: dict[str, set[tuple[str, ...]]] = {}
        for cs_start, c_path in ns_spans:
            if c_path and "<anon>" not in c_path:
                for p_len in range(1, len(c_path) + 1):
                    pref = c_path[:p_len]
                    prev_o = ns_first_off.get(pref)
                    if prev_o is None or cs_start < prev_o:
                        ns_first_off[pref] = cs_start
                    ns_source_files.setdefault(pref, set()).add(path)
                    if p_len >= 2:
                        c_name = pref[-1]
                        p_sc = pref[:-1]
                        child_parents_f.setdefault(c_name, set()).add(p_sc)
                        all_ns_child_parents.setdefault(c_name, set()).add(p_sc)
        file_ns_first_offset[path] = ns_first_off
        file_ns_child_parents[path] = child_parents_f

        tags_by_scope: dict[tuple[str, tuple[str, ...]], list[int]] = {}
        tag_scopes_by_n: dict[str, set[tuple[str, ...]]] = {}
        for _s_start, _s_end, s_path, t_off, tname in tag_decls:
            tags_by_scope.setdefault((tname, s_path), []).append(t_off)
            if s_path and "<anon>" not in s_path:
                tag_scopes_by_n.setdefault(tname, set()).add(s_path)
            if "<anon>" not in s_path:
                q_t = "::".join(s_path + (tname,)) if s_path else tname
                s_tsf = type_source_files.setdefault(q_t, set())
                s_tsf.add(path)
                if s_path:
                    type_source_files_by_name.setdefault(tname, {})[s_path] = s_tsf
        file_tag_types_by_scope[path] = tags_by_scope
        file_tag_type_scopes_by_name[path] = tag_scopes_by_n
        raw_file_directives.append((path, u_dirs, a_dirs, ta_dirs, ud_dirs))

    # Pass 0b: Resolve outer namespace aliases & `using namespace` directives in interleaved declaration order,
    # iterating to a bounded cross-file fixed point (double-buffered per-file cross-file edges + cycle guard)
    # whenever >=2 files declare namespace directives/aliases so cross-file `using namespace` + alias chains are
    # 100% upload-order independent while preserving strict same-file declaration-order offsets!
    def _run_pass0b_ns_resolution(
        prior_edges_by_file: dict[str, list[tuple[str, int, str]]],
    ) -> dict[str, list[tuple[str, int, str]]]:
        use_prior_cf = bool(prior_edges_by_file)
        next_edges_by_file: dict[str, list[tuple[str, int, str]]] = {}
        if not use_prior_cf:
            rev_ns_using.clear()
            rev_ns_using_seen.clear()
            ns_reach_cache.clear()
            child_ns_reach_cache.clear()
            node_to_reach_caches.clear()
        for path, u_dirs, a_dirs, _ta_dirs, _ud_dirs in raw_file_directives:
            if use_prior_cf:
                rev_ns_using.clear()
                rev_ns_using_seen.clear()
                ns_reach_cache.clear()
                child_ns_reach_cache.clear()
                node_to_reach_caches.clear()
                for ep, e_list in prior_edges_by_file.items():
                    if ep == path:
                        continue
                    src_list = next_edges_by_file.get(ep, e_list)
                    for tgt_ns_s, eo_i, src_ns_s in src_list:
                        ek_p = (ep, src_ns_s, tgt_ns_s)
                        if ek_p not in rev_ns_using_seen:
                            rev_ns_using_seen.add(ek_p)
                            rev_ns_using.setdefault(tgt_ns_s, []).append((ep, eo_i, src_ns_s))
            path_edges: list[tuple[str, int, str]] = []
            next_edges_by_file[path] = path_edges
            ns_by_scope: dict[tuple[str, tuple[str, ...]], tuple[list[int], list[tuple[str, ...]]]] = {}
            alias_names_set: set[str] = set()
            degraded_alias_set: set[str] = set()
            file_ns_aliases_by_scope[path] = ns_by_scope
            file_ns_alias_names[path] = alias_names_set
            file_degraded_alias_names[path] = degraded_alias_set
            anon_u_raw: dict[tuple[str, ...], list[tuple[int, int, int, str]]] = {}
            file_anon_using_raw[path] = anon_u_raw
            child_parents_f = file_ns_child_parents[path]

            # Merge `a_dirs` and `u_dirs` by declaration offset so `namespace Alias = Bus; using namespace Alias;`
            # and `using namespace Outer; using namespace Bus;` resolve strictly in C++ declaration order!
            ai = 0
            ui = 0
            na = len(a_dirs)
            nu = len(u_dirs)
            while ai < na or ui < nu:
                bfs_steps[0] += 1
                if bfs_steps[0] > _MAX_USING_BFS_STEPS:
                    using_budget_exceeded[0] = True
                    break
                if ai < na and (ui >= nu or a_dirs[ai][3] <= u_dirs[ui][3]):
                    _s_start, _s_end, s_path, a_off, alias_name, t_is_global, t_segs = a_dirs[ai]
                    ai += 1
                    canon_ns = _resolve_ns_alias_target(path, t_segs, t_is_global, a_off, a_off, s_path)
                    if canon_ns is None:
                        continue
                    alias_names_set.add(alias_name)
                    all_ns_alias_names.add(alias_name)
                    if canon_ns == _DEGRADED_NS_SENTINEL:
                        degraded_alias_set.add(alias_name)
                    key_n = (alias_name, s_path)
                    bucket_n = ns_by_scope.get(key_n)
                    if bucket_n is None:
                        ns_by_scope[key_n] = ([a_off], [canon_ns])
                    else:
                        bucket_n[0].append(a_off)
                        bucket_n[1].append(canon_ns)
                    if "<anon>" not in s_path:
                        q_ns = "::".join(s_path + (alias_name,)) if s_path else alias_name
                        entry_ns = (path, canon_ns)
                        ns_lst = qual_ns_aliases_by_q.setdefault(q_ns, [])
                        if entry_ns not in ns_lst:
                            ns_lst[:] = [e for e in ns_lst if e[0] != path]
                            ns_lst.append(entry_ns)
                    if s_path and "<anon>" not in s_path:
                        child_parents_f.setdefault(alias_name, set()).add(s_path)
                        all_ns_child_parents.setdefault(alias_name, set()).add(s_path)
                        # Invalidate BOTH `(path, alias_name, True/False)` caches and their `node_to_reach_caches` tags!
                        for sh_flag in (True, False):
                            old_r = child_ns_reach_cache.pop((path, alias_name, sh_flag), None)
                            if old_r is not None:
                                old_tag = ("child", path, alias_name, sh_flag)
                                for n_k in old_r:
                                    t_set = node_to_reach_caches.get(n_k)
                                    if t_set is not None:
                                        t_set.discard(old_tag)
                else:
                    s_start, s_end, s_path, u_off, u_is_global, u_segs = u_dirs[ui]
                    ui += 1
                    canon_u = _resolve_ns_alias_target(path, u_segs, u_is_global, u_off, u_off, s_path)
                    if canon_u is None:
                        continue
                    canon_u_str = "<degraded>" if canon_u == _DEGRADED_NS_SENTINEL else "::".join(canon_u)
                    if not canon_u_str:
                        continue
                    if "<anon>" in s_path:
                        anon_u_raw.setdefault(s_path, []).append((u_off, s_start, s_end, canon_u_str))
                    else:
                        src_ns_str = "::".join(s_path)
                        edge_dedup_k = (path, src_ns_str, canon_u_str)
                        if edge_dedup_k not in rev_ns_using_seen:
                            rev_ns_using_seen.add(edge_dedup_k)
                            path_edges.append((canon_u_str, u_off, src_ns_str))
                            rev_ns_using.setdefault(canon_u_str, []).append((path, u_off, src_ns_str))
                            _on_pass0b_new_using_edge(path, u_off, src_ns_str, canon_u_str)
            if using_budget_exceeded[0]:
                break
        if use_prior_cf:
            rev_ns_using.clear()
            rev_ns_using_seen.clear()
            for ep, e_list in next_edges_by_file.items():
                for tgt_ns_s, eo_i, src_ns_s in e_list:
                    ek_f = (ep, src_ns_s, tgt_ns_s)
                    if ek_f not in rev_ns_using_seen:
                        rev_ns_using_seen.add(ek_f)
                        rev_ns_using.setdefault(tgt_ns_s, []).append((ep, eo_i, src_ns_s))
        return next_edges_by_file

    if len(scan_metas) > 1 and sum(1 for _, u_d, a_d, _, _ in raw_file_directives if u_d or a_d) >= 2:
        max_cf_ns_passes = min(max(len(scan_metas) + 2, 4), 32)
        seen_ns_snaps: set[tuple[Any, ...]] = set()
        prior_ns_edges: dict[str, list[tuple[str, int, str]]] = {}
        for _cf_ns in range(max_cf_ns_passes):
            if using_budget_exceeded[0]:
                break
            prior_ns_edges = _run_pass0b_ns_resolution(prior_ns_edges)
            cur_ns_key = (
                tuple(
                    sorted(
                        (p_k, tuple(sorted((k_n, tuple(v_n[1])) for k_n, v_n in m_n.items())))
                        for p_k, m_n in file_ns_aliases_by_scope.items()
                    )
                ),
                tuple(sorted((t_k, tuple(sorted(e_l))) for t_k, e_l in rev_ns_using.items())),
            )
            if cur_ns_key in seen_ns_snaps:
                break
            seen_ns_snaps.add(cur_ns_key)
        else:
            if _DEGRADED_STOP_QUAL in stop_depth:
                using_budget_exceeded[0] = True
    else:
        _run_pass0b_ns_resolution({})

    # Clear partial Pass 0b caches before resolving type aliases, using-declarations, and Stage 2.
    ns_reach_cache.clear()
    child_ns_reach_cache.clear()
    node_to_reach_caches.clear()

    # Pass 0b-2: Resolve outer type aliases (`using A = T;` / `typedef`) interleaved with RELEVANT type
    # `using-declaration`s (`ud_name in declared_type_short_names` or degraded) to a bounded cross-file fixed point!
    # Unrelated enum/value `using N::X;` declarations are NEVER scanned here and NEVER consume shared BFS budget!
    ud_target_ns_cache: dict[tuple[str, int, tuple[str, ...], bool, tuple[str, ...]], tuple[str, ...] | None] = {}

    def _resolve_outer_ud_target_ns_cached(
        path_k: str,
        ud_off: int,
        s_path: tuple[str, ...],
        ud_is_g: bool,
        ud_q_segs: tuple[str, ...],
    ) -> tuple[str, ...] | None:
        ck_u = (path_k, ud_off, s_path, ud_is_g, ud_q_segs)
        if ck_u in ud_target_ns_cache:
            return ud_target_ns_cache[ck_u]
        res_u = _resolve_ns_alias_target(path_k, ud_q_segs, ud_is_g, ud_off, ud_off, s_path)
        ud_target_ns_cache[ck_u] = res_u
        return res_u

    pass0b2_work: list[
        tuple[
            str,
            list[tuple[int, int, tuple[str, ...], int, str, str, bool]],
            list[tuple[int, int, tuple[str, ...], int, bool, tuple[str, ...], str]],
        ]
    ] = [
        (
            path,
            ta_dirs,
            [u for u in ud_dirs if u[6] in declared_type_short_names or u[5] == _DEGRADED_NS_SENTINEL],
        )
        for path, _u_dirs, _a_dirs, ta_dirs, ud_dirs in raw_file_directives
    ]
    terminal_type_items: dict[tuple[str, str, int], tuple[str, bool, tuple[str, ...]]] = {}

    def _is_terminal_concrete_type(res_t: tuple[str, bool, tuple[str, ...]]) -> bool:
        r_t, r_g, r_sc = res_t
        q_c = r_t if r_g else ("::".join(r_sc + (r_t,)) if r_sc else r_t)
        return q_c in type_source_files and q_c not in qual_type_aliases_by_q

    def _run_pass0b2_type_resolution() -> None:
        for path, ta_dirs, type_ud_dirs in pass0b2_work:
            ta_by_scope: dict[tuple[str, tuple[str, ...]], tuple[list[int], list[tuple[str, bool, tuple[str, ...]]]]] = {}
            ta_scopes_by_n: dict[str, set[tuple[str, ...]]] = {}
            file_type_aliases_by_scope[path] = ta_by_scope
            file_type_alias_scopes_by_name[path] = ta_scopes_by_n
            ti = 0
            udi = 0
            nt = len(ta_dirs)
            nud = len(type_ud_dirs)
            while ti < nt or udi < nud:
                if ti < nt and (udi >= nud or ta_dirs[ti][3] <= type_ud_dirs[udi][3]):
                    idx_t = ti
                    _s_start, _s_end, s_path, t_off, a_name, raw_t_type, raw_t_glob = ta_dirs[ti]
                    ti += 1
                    term_k = (path, "ta", idx_t)
                    cached_term = terminal_type_items.get(term_k)
                    if cached_term is not None:
                        r_t, r_g, r_sc = cached_term
                    else:
                        bfs_steps[0] += 1
                        if bfs_steps[0] > _MAX_USING_BFS_STEPS:
                            using_budget_exceeded[0] = True
                            return
                        r_t, r_g, r_sc = _resolve_type_expr_once(path, raw_t_type, raw_t_glob, t_off, t_off, s_path)
                        if _is_terminal_concrete_type((r_t, r_g, r_sc)):
                            terminal_type_items[term_k] = (r_t, r_g, r_sc)
                    key_t = (a_name, s_path)
                    bucket_t = ta_by_scope.get(key_t)
                    if bucket_t is None:
                        ta_by_scope[key_t] = ([t_off], [(r_t, r_g, r_sc)])
                    else:
                        bucket_t[0].append(t_off)
                        bucket_t[1].append((r_t, r_g, r_sc))
                    if s_path and "<anon>" not in s_path:
                        ta_scopes_by_n.setdefault(a_name, set()).add(s_path)
                    if "<anon>" not in s_path:
                        q_key = "::".join(s_path + (a_name,)) if s_path else a_name
                        entry_q = (path, (r_t, r_g, r_sc))
                        q_lst = qual_type_aliases_by_q.setdefault(q_key, [])
                        if entry_q not in q_lst:
                            q_lst[:] = [e for e in q_lst if e[0] != path]
                            q_lst.append(entry_q)
                        if s_path:
                            qual_type_aliases_by_name.setdefault(a_name, {})[s_path] = q_lst
                    if cached_term is None:
                        for ck_t in [k_c for k_c in type_using_reach_cache if k_c[1] == a_name]:
                            type_using_reach_cache.pop(ck_t, None)
                else:
                    idx_u = udi
                    _s_start, _s_end, s_path, ud_off, ud_is_g, ud_q_segs, ud_name = type_ud_dirs[udi]
                    udi += 1
                    term_k = (path, "ud", idx_u)
                    cached_term = terminal_type_items.get(term_k)
                    if cached_term is not None:
                        resolved_ud_t: tuple[str, bool, tuple[str, ...]] | None = cached_term
                    else:
                        bfs_steps[0] += 1
                        if bfs_steps[0] > _MAX_USING_BFS_STEPS:
                            using_budget_exceeded[0] = True
                            return
                        target_ns = _resolve_outer_ud_target_ns_cached(path, ud_off, s_path, ud_is_g, ud_q_segs)
                        if target_ns is None:
                            continue
                        resolved_ud_t = None
                        if target_ns == _DEGRADED_NS_SENTINEL:
                            if _DEGRADED_STOP_QUAL in stop_depth:
                                resolved_ud_t = (_DEGRADED_STOP_QUAL, True, ())
                        else:
                            resolved_ud_t = _lookup_qualified_type_in_ns(path, target_ns, ud_name, ud_off)
                        if resolved_ud_t is not None and _is_terminal_concrete_type(resolved_ud_t):
                            terminal_type_items[term_k] = resolved_ud_t
                    if resolved_ud_t is not None:
                        key_t = (ud_name, s_path)
                        bucket_t = ta_by_scope.get(key_t)
                        if bucket_t is None:
                            ta_by_scope[key_t] = ([ud_off], [resolved_ud_t])
                        else:
                            bucket_t[0].append(ud_off)
                            bucket_t[1].append(resolved_ud_t)
                        if s_path and "<anon>" not in s_path:
                            ta_scopes_by_n.setdefault(ud_name, set()).add(s_path)
                        if "<anon>" not in s_path:
                            q_key = "::".join(s_path + (ud_name,)) if s_path else ud_name
                            entry_q = (path, resolved_ud_t)
                            q_lst = qual_type_aliases_by_q.setdefault(q_key, [])
                            if entry_q not in q_lst:
                                q_lst[:] = [e for e in q_lst if e[0] != path]
                                q_lst.append(entry_q)
                            if s_path:
                                qual_type_aliases_by_name.setdefault(ud_name, {})[s_path] = q_lst
                        if cached_term is None:
                            for ck_t in [k_c for k_c in type_using_reach_cache if k_c[1] == ud_name]:
                                type_using_reach_cache.pop(ck_t, None)

    if len(scan_metas) > 1 and sum(1 for _, ta_d, tud_d in pass0b2_work if ta_d or tud_d) >= 2:
        max_cf_type_passes = min(max(len(scan_metas) + 2, 4), 32)
        seen_ta_snaps: set[tuple[Any, ...]] = set()
        for _cf_i in range(max_cf_type_passes):
            if using_budget_exceeded[0]:
                break
            _run_pass0b2_type_resolution()
            type_using_reach_cache.clear()
            cur_ta_key = tuple(
                sorted(
                    (p_k, tuple(sorted((k_t, tuple(v_t[1])) for k_t, v_t in m_t.items())))
                    for p_k, m_t in file_type_aliases_by_scope.items()
                )
            )
            if cur_ta_key in seen_ta_snaps:
                break
            seen_ta_snaps.add(cur_ta_key)
        else:
            if _DEGRADED_STOP_QUAL in stop_depth:
                using_budget_exceeded[0] = True
    else:
        _run_pass0b2_type_resolution()
        type_using_reach_cache.clear()

    # Single O(V + E) reverse reachability check for `"<degraded>"` so `Wrapper -> ... -> <degraded>` propagates everywhere!
    ns_reaches_degraded_names: set[str] = set()
    has_any_degraded_using = False
    if "<degraded>" in rev_ns_using:
        has_any_degraded_using = True
        for meta in scan_metas:
            deg_reach = _get_ns_using_reach(meta["path"], "<degraded>")
            for ns_s in deg_reach:
                if ns_s and ns_s != "<degraded>":
                    ns_reaches_degraded_names.add(ns_s.rsplit("::", 1)[-1])
    if not has_any_degraded_using:
        for anon_map in file_anon_using_raw.values():
            if any(tgt == "<degraded>" for entries in anon_map.values() for _, _, _, tgt in entries):
                has_any_degraded_using = True
                break
    has_any_degraded_alias = any(bool(s) for s in file_degraded_alias_names.values())

    def _get_callee_using_reach(
        path_k: str, callee: str, *, shadow_intermediate: bool = True
    ) -> dict[str, dict[str, list[tuple[int, int]]]]:
        """Lazily compute `{ns_str: {cand_qual: [(start_off, block_off), ...]}}` via O(V + E) reverse propagation from all
        scanned definitions (and outer `using` declarations) of `callee`, preserving exact disjoint visibility intervals."""
        ck = (path_k, callee, shadow_intermediate)
        cached = callee_using_reach_cache.get(ck)
        if cached is not None:
            return cached
        if using_budget_exceeded[0]:
            return {}
        reach: dict[str, dict[str, list[tuple[int, int]]]] = {}
        queue: list[tuple[str, str, int, int]] = []
        direct_owner_off: dict[str, int] = {}
        for cand in short_to_quals.get(callee, ()):
            if "::" not in cand:
                continue
            c_off = _fn_first_off(path_k, cand)
            if c_off is None:
                continue
            def_ns = cand.rsplit("::", 1)[0]
            prev_do = direct_owner_off.get(def_ns)
            if prev_do is None or c_off < prev_do:
                direct_owner_off[def_ns] = c_off
            bkt_d = reach.setdefault(def_ns, {})
            changed_d, stored_d = _insert_reach_interval(bkt_d, cand, c_off, _INF_OFF)
            if changed_d and stored_d is not None and def_ns in rev_ns_using:
                queue.append((def_ns, cand, stored_d[0], stored_d[1]))
        # Also seed named-namespace outer `using-declaration`s in strict O(occurrences of `callee`) (same-file + cross-file!)
        ufn_map_f = file_using_fn_decls_by_scope.get(path_k, {})
        for u_sc in file_using_fn_scopes_by_name.get(path_k, {}).get(callee, ()):
            ufn_e = ufn_map_f.get((callee, u_sc))
            if ufn_e is None:
                continue
            u_offs, u_vals = ufn_e
            u_ns = "::".join(u_sc)
            for uo_i, uv_i in zip(u_offs, u_vals):
                prev_do = direct_owner_off.get(u_ns)
                if prev_do is None or uo_i < prev_do:
                    direct_owner_off[u_ns] = uo_i
                bkt_u = reach.setdefault(u_ns, {})
                changed_u, stored_u = _insert_reach_interval(bkt_u, uv_i, uo_i, _INF_OFF)
                if changed_u and stored_u is not None and u_ns in rev_ns_using:
                    queue.append((u_ns, uv_i, stored_u[0], stored_u[1]))
        if len(scan_metas) > 1:
            for u_ns, entries_uf in qual_using_fn_by_name.get(callee, {}).items():
                for decl_p, uv_i in entries_uf:
                    if decl_p == path_k:
                        continue
                    prev_do = direct_owner_off.get(u_ns)
                    if prev_do is None or -1 < prev_do:
                        direct_owner_off[u_ns] = -1
                    bkt_u = reach.setdefault(u_ns, {})
                    changed_u, stored_u = _insert_reach_interval(bkt_u, uv_i, -1, _INF_OFF)
                    if changed_u and stored_u is not None and u_ns in rev_ns_using:
                        queue.append((u_ns, uv_i, stored_u[0], stored_u[1]))
        q_i = 0
        while q_i < len(queue):
            bfs_steps[0] += 1
            if bfs_steps[0] > _MAX_USING_BFS_STEPS:
                using_budget_exceeded[0] = True
                break
            cur_ns, cand_q, cur_start, cur_block = queue[q_i]
            q_i += 1
            cur_bkt = reach.get(cur_ns)
            if cur_bkt is None:
                continue
            cur_ivs = cur_bkt.get(cand_q)
            if not cur_ivs or not any(es <= cur_start and eb >= cur_block for es, eb in cur_ivs):
                continue
            rev_edges = rev_ns_using.get(cur_ns, ())
            bfs_steps[0] += len(rev_edges)
            if bfs_steps[0] > _MAX_USING_BFS_STEPS:
                using_budget_exceeded[0] = True
                break
            for e_path, e_off, src_ns in rev_edges:
                eff_e = e_off if e_path == path_k else -1
                nxt_start = max(cur_start, eff_e)
                nxt_block = cur_block
                # ISO C++17/20 `[namespace.qual]`: an intermediate named namespace directly declaring `callee`
                # at `d_off` hides declarations from its own `using namespace` directives ONLY at offsets >= `d_off`!
                if shadow_intermediate and src_ns:
                    d_off = direct_owner_off.get(src_ns)
                    if d_off is not None and cand_q != f"{src_ns}::{callee}":
                        nxt_block = min(nxt_block, d_off)
                if nxt_start >= nxt_block:
                    continue
                bkt = reach.setdefault(src_ns, {})
                changed, stored = _insert_reach_interval(bkt, cand_q, nxt_start, nxt_block)
                if changed and stored is not None and src_ns in rev_ns_using:
                    queue.append((src_ns, cand_q, stored[0], stored[1]))
        callee_using_reach_cache[ck] = reach
        return reach

    _DECL_SPEC_WORDS = frozenset(
        {
            "static",
            "const",
            "volatile",
            "inline",
            "extern",
            "mutable",
            "thread_local",
            "register",
            "constexpr",
            "constinit",
            "struct",
            "class",
            "union",
            "typename",
        }
    )

    def _scan_receiver_decl_before(
        search_txt: str,
        word_start: int,
        word_end: int,
        *,
        allow_param_boundary: bool = False,
        base_off: int = 0,
        bracket_open_to_close: dict[int, int] | None = None,
        bracket_close_to_open: dict[int, int] | None = None,
        paren_open_to_close: dict[int, int] | None = None,
    ) -> tuple[str, bool] | None:
        """Zero-backtracking single-pass O(1)-amortized token scan verifying that `search_txt[word_start:word_end]`
        is an actual C++ variable/parameter declaration of a declared user type (never an expression like
        `if (enabled && r != nullptr)`, `enabled && r[0].ready()`, or deeply nested `r[r[...]]`)."""
        n_txt = len(search_txt)
        # Fast O(1) prefix gate: a declaration variable can NEVER directly follow `[`/`(`/`.`/operators without a type
        if word_start <= 0:
            return None
        prev_imm = search_txt[word_start - 1]
        if not (prev_imm.isspace() or prev_imm in ("*", "&")):
            return None

        # Step 0: verify complete post-declarator suffix (using O(1) precomputed `[`/`(` maps when provided!)
        j = word_end
        while j < n_txt and search_txt[j].isspace():
            j += 1
        saw_array = False
        while j < n_txt and search_txt[j] == "[":
            if bracket_open_to_close is not None:
                abs_cl = bracket_open_to_close.get(base_off + j)
                close_sq = (abs_cl - base_off) if (abs_cl is not None and abs_cl >= base_off) else -1
            else:
                close_sq = _skip_balanced_forward(search_txt, j, "[", "]")
            if close_sq < 0 or close_sq >= n_txt:
                return None
            saw_array = True
            j = close_sq + 1
            while j < n_txt and search_txt[j].isspace():
                j += 1
        next_ch = search_txt[j] if j < n_txt else ""
        next2 = search_txt[j : j + 2] if j < n_txt else ""
        if allow_param_boundary:
            # Parameter list slice: after optional `[]`, declarator ends at EOF, `,`, single `=`, or `)`
            if next_ch not in ("", ",", "=", ")") or next2 == "==":
                return None
        else:
            if next_ch == "(" and not saw_array:
                # Direct-init `Radio r(arg);` must end with `;` or `,` immediately after `)` (not `.ready()`)
                if paren_open_to_close is not None:
                    abs_ci = paren_open_to_close.get(base_off + j)
                    close_init = (abs_ci - base_off) if (abs_ci is not None and abs_ci >= base_off) else -1
                else:
                    close_init = _skip_balanced_forward(search_txt, j, "(", ")")
                if close_init < 0 or close_init >= n_txt:
                    return None
                after_init = close_init + 1
                while after_init < n_txt and search_txt[after_init].isspace():
                    after_init += 1
                if after_init >= n_txt or search_txt[after_init] not in (";", ","):
                    return None
            elif next_ch not in (";", "=", "{", ",", ":", ")") or next2 in ("==", "::"):
                return None

        k = word_start - 1
        saw_sep = False
        saw_amp = False
        # Step 1: skip pointer/reference/cv qualifiers backward (`*`, `&`, `const`, `volatile`)
        while k >= 0:
            while k >= 0 and search_txt[k].isspace():
                saw_sep = True
                k -= 1
            if k < 0:
                break
            ch = search_txt[k]
            if ch in ("*", "&"):
                saw_sep = True
                if ch == "&":
                    saw_amp = True
                k -= 1
                continue
            # Reject member/qualified access (`obj.r`, `p->r`, `Ns::r`)
            if ch == "." or (ch == ">" and k > 0 and search_txt[k - 1] == "-") or (ch == ":" and k > 0 and search_txt[k - 1] == ":"):
                return None
            w, prev_k = _read_word_backward(search_txt, k)
            if w in ("const", "volatile"):
                saw_sep = True
                k = prev_k
                continue
            break
        if not saw_sep or k < 0:
            return None
        # Arrays of references (`T& r[0]` / `enabled && r[0]...`) are illegal in C++
        if saw_amp and saw_array:
            return None

        # Step 2: read qualified type name backward (`Seg`, optional `::Seg`, optional global-root `::`)
        last_seg, k = _read_word_backward(search_txt, k)
        if not last_seg or last_seg in _ISO_CPP20_KEYWORDS or last_seg not in declared_type_short_names:
            return None
        segs: list[str] = [last_seg]
        global_rooted = False
        while k >= 0:
            while k >= 0 and search_txt[k].isspace():
                k -= 1
            if k >= 1 and search_txt[k] == ":" and search_txt[k - 1] == ":":
                k -= 2
                while k >= 0 and search_txt[k].isspace():
                    k -= 1
                prev_seg, next_k = _read_word_backward(search_txt, k)
                if prev_seg and prev_seg not in _ISO_CPP20_KEYWORDS:
                    segs.append(prev_seg)
                    if len(segs) > _MAX_CONTAINER_DEPTH:
                        return None
                    k = next_k
                    continue
                # Preceded by nothing, punctuation, or a C++ keyword (e.g. `static::Radio` / `const::Radio`)
                global_rooted = True
                break
            break

        # Step 3: skip leading declaration specifiers & attributes backward, then verify a valid declaration boundary
        saw_extern = False
        while k >= 0:
            while k >= 0 and search_txt[k].isspace():
                k -= 1
            if k < 0:
                break
            if search_txt[k] == "]":
                if bracket_close_to_open is not None:
                    abs_op = bracket_close_to_open.get(base_off + k)
                    op_b = (abs_op - base_off) if (abs_op is not None and abs_op >= base_off) else -1
                else:
                    op_b = _skip_balanced_backward(search_txt, k, "[", "]")
                if op_b >= 0:
                    k = op_b - 1
                    continue
            w, prev_k = _read_word_backward(search_txt, k)
            if w in _DECL_SPEC_WORDS:
                if w == "extern":
                    saw_extern = True
                k = prev_k
                continue
            break

        # Non-extern reference variables inside a block/file MUST have an initializer (`=`/`{`/`(`), never bare `;`
        # (rejects standalone expression statements like `enabled && r;` or `mask & r;`).
        if not allow_param_boundary and saw_amp and not saw_extern and next_ch in (";", ","):
            return None

        if allow_param_boundary:
            if k >= 0 and search_txt[k] != ",":
                return None
        else:
            if k >= 0:
                b_ch = search_txt[k]
                if b_ch == "(":
                    # Inside a function body, `(` only starts a declaration after `if`/`if constexpr`/`while`/`switch`/`for`/`catch`
                    ctrl_w = _read_ctrl_keyword_before_paren(search_txt, k)
                    if ctrl_w in ("if", "switch"):
                        if next_ch not in ("=", "{", ";", "("):
                            return None
                    elif ctrl_w == "while":
                        if next_ch not in ("=", "{"):
                            return None
                    elif ctrl_w == "for":
                        if next_ch not in ("=", "{", ";", ":", "("):
                            return None
                    elif ctrl_w == "catch":
                        if next_ch != ")":
                            return None
                    else:
                        return None
                elif b_ch in (";", "{", "}", ":"):
                    if next_ch in (")", ":"):
                        return None
                else:
                    return None
            else:
                if next_ch in (")", ":"):
                    return None

        segs.reverse()
        return "::".join(segs), global_rooted

    def _is_in_excluded(off: int, starts: list[int], spans: list[tuple[int, int]]) -> bool:
        idx = bisect.bisect_right(starts, off) - 1
        return idx >= 0 and spans[idx][0] <= off < spans[idx][1]

    def _read_member_receiver(
        ft: str,
        end_idx: int,
        min_idx: int,
        bracket_close_to_open: dict[int, int],
    ) -> tuple[str, bool, bool, tuple[str, ...]]:
        """Read receiver `(word, is_qualified, is_global_rooted, qual_segs)` before `.` or `->`, skipping O(1)
        balanced trailing `[...]` subscripts while preserving `::` / namespace prefixes (`::r[0].stop()`, `Bus::r[0].stop()`)."""
        idx = end_idx
        while idx >= min_idx and ft[idx].isspace():
            idx -= 1
        while idx >= min_idx and ft[idx] == "]":
            op_sq = bracket_close_to_open.get(idx)
            if op_sq is None or op_sq < min_idx:
                return "", False, False, ()
            idx = op_sq - 1
            while idx >= min_idx and ft[idx].isspace():
                idx -= 1
        word, before_word = _read_word_backward(ft, idx)
        if not word:
            return "", False, False, ()
        is_q, is_g, q_list, _ = _read_qualified_prefix_backward(ft, before_word)
        return word, is_q, is_g, tuple(q_list)

    def _lookup_member_target(
        resolved_type: str,
        resolved_global: bool,
        resolved_scope: tuple[str, ...],
        callee: str,
    ) -> str | None:
        if resolved_global:
            cand = f"{resolved_type}::{callee}"
            return cand if cand in defs_by_qual else None
        for k in range(len(resolved_scope), -1, -1):
            prefix = "::".join(resolved_scope[:k])
            cand = f"{prefix}::{resolved_type}::{callee}" if prefix else f"{resolved_type}::{callee}"
            if cand in defs_by_qual:
                return cand
        return None

    def _has_outer_degraded_using(path_k: str, b_start: int, enclosing_path: tuple[str, ...]) -> bool:
        if "<degraded>" not in rev_ns_using and not file_anon_using_raw.get(path_k):
            return False
        for k_u in range(len(enclosing_path), -1, -1):
            if _scope_reaches_ns_before(path_k, enclosing_path[:k_u], "<degraded>", b_start):
                return True
        return False

    def _collect_callee_matches_in_ns(
        reach: dict[str, dict[str, list[tuple[int, int]]]],
        ns_str: str,
        b_start: int,
        matched: list[str],
    ) -> bool:
        """Append visible `cand_qual`s from `reach[ns_str]` (at `b_start`); return True if ambiguous (>=2)."""
        bkt = reach.get(ns_str)
        if not bkt:
            return False
        for cand_q, ivs_q in bkt.items():
            if _is_off_in_intervals(ivs_q, b_start) and cand_q not in matched:
                matched.append(cand_q)
                if len(matched) >= 2:
                    return True
        return False

    def _get_outer_using_matches_for_fn(
        path_k: str,
        callee: str,
        b_start: int,
        enclosing_path: tuple[str, ...],
        outer_match_cache: dict[str, list[str]],
    ) -> list[str]:
        """Return up to 2 distinct qualified targets matching `callee` via outer `using namespace` visible at
        `(b_start, enclosing_path)` using O(1) lazy reverse-reachability lookup (zero O(N^2) chain expansion!)."""
        cached = outer_match_cache.get(callee)
        if cached is not None:
            return cached
        reach = _get_callee_using_reach(path_k, callee, shadow_intermediate=False)
        matched: list[str] = []
        if reach:
            anon_map = file_anon_using_raw.get(path_k, {})
            for k_u in range(len(enclosing_path), -1, -1):
                sc_u = enclosing_path[:k_u]
                if "<anon>" in sc_u:
                    for u_off, s_start, s_end, tgt_s in anon_map.get(sc_u, ()):
                        if u_off < b_start and s_start <= b_start < s_end:
                            if _collect_callee_matches_in_ns(reach, tgt_s, b_start, matched):
                                outer_match_cache[callee] = matched
                                return matched
                else:
                    if _collect_callee_matches_in_ns(reach, "::".join(sc_u), b_start, matched):
                        outer_match_cache[callee] = matched
                        return matched
        outer_match_cache[callee] = matched
        return matched

    def _lookup_qualified_callee_in_ns(
        path_k: str,
        target_ns: tuple[str, ...],
        callee: str,
        b_start: int,
    ) -> str | None:
        """ISO C++17/20 `[namespace.qual]` lookup of `target_ns::callee`: visible direct member or `using-declaration`
        first, else transitive `using namespace` inside `target_ns` (including degraded depth/budget fallback)."""
        cand = "::".join(target_ns + (callee,))
        if cand in defs_by_qual and _is_fn_visible_before(path_k, cand, b_start):
            return cand
        u_fn_hit = _lookup_using_fn_in_scope(path_k, callee, target_ns, b_start)
        if u_fn_hit is not None:
            return u_fn_hit
        ns_str = "::".join(target_ns)
        reach = _get_callee_using_reach(path_k, callee, shadow_intermediate=True)
        matched: list[str] = []
        if _collect_callee_matches_in_ns(reach, ns_str, b_start, matched):
            return None
        if len(matched) == 1:
            return matched[0]
        if _DEGRADED_STOP_QUAL in stop_depth and (
            using_budget_exceeded[0]
            or ("<degraded>" in rev_ns_using and _scope_reaches_ns_before(path_k, target_ns, "<degraded>", b_start))
        ):
            return _DEGRADED_STOP_QUAL
        return None

    # Pass 0c: Resolve RELEVANT outer function `using-declaration`s (`ud_name in short_to_quals` or degraded) to a
    # bounded cross-file fixed point! Unrelated enum/value `using`s are filtered out upfront (0 budget steps!), and
    # already-resolved entries are skipped on subsequent passes so only pending cross-file chains re-evaluate.
    fn_uds_by_file: dict[str, list[tuple[tuple[str, ...], int, tuple[str, ...], str]]] = {}
    for path, _u_dirs, _a_dirs, _ta_dirs, ud_dirs in raw_file_directives:
        if using_budget_exceeded[0]:
            break
        f_list: list[tuple[tuple[str, ...], int, tuple[str, ...], str]] = []
        for _s_start, _s_end, s_path, ud_off, ud_is_g, ud_q_segs, ud_name in ud_dirs:
            if ud_name not in short_to_quals and ud_q_segs != _DEGRADED_NS_SENTINEL:
                continue
            target_ns = _resolve_outer_ud_target_ns_cached(path, ud_off, s_path, ud_is_g, ud_q_segs)
            if target_ns is not None:
                f_list.append((s_path, ud_off, target_ns, ud_name))
        if f_list:
            fn_uds_by_file[path] = f_list

    resolved_fn_ud_items: dict[tuple[str, int], str] = {}

    def _run_pass0c_fn_using_resolution() -> int:
        pending_count = 0
        for path, fn_uds in fn_uds_by_file.items():
            ufn_by_scope = file_using_fn_decls_by_scope.setdefault(path, {})
            ufn_scopes_by_n = file_using_fn_scopes_by_name.setdefault(path, {})
            for idx_fu, (s_path, ud_off, target_ns, ud_name) in enumerate(fn_uds):
                item_k = (path, idx_fu)
                if item_k in resolved_fn_ud_items:
                    continue
                bfs_steps[0] += 1
                if bfs_steps[0] > _MAX_USING_BFS_STEPS:
                    using_budget_exceeded[0] = True
                    return pending_count
                if target_ns == _DEGRADED_NS_SENTINEL:
                    fn_hit = _DEGRADED_STOP_QUAL if _DEGRADED_STOP_QUAL in stop_depth else None
                else:
                    fn_hit = _lookup_qualified_callee_in_ns(path, target_ns, ud_name, ud_off)
                if fn_hit is None:
                    pending_count += 1
                    continue
                resolved_fn_ud_items[item_k] = fn_hit
                key_uf = (ud_name, s_path)
                bkt_uf = ufn_by_scope.get(key_uf)
                if bkt_uf is None:
                    ufn_by_scope[key_uf] = ([ud_off], [fn_hit])
                else:
                    ins_f = bisect.bisect_right(bkt_uf[0], ud_off)
                    if ins_f > 0 and bkt_uf[0][ins_f - 1] == ud_off:
                        bkt_uf[1][ins_f - 1] = fn_hit
                    else:
                        bkt_uf[0].insert(ins_f, ud_off)
                        bkt_uf[1].insert(ins_f, fn_hit)
                if s_path and "<anon>" not in s_path:
                    ufn_scopes_by_n.setdefault(ud_name, set()).add(s_path)
                if "<anon>" not in s_path:
                    q_uf = "::".join(s_path + (ud_name,)) if s_path else ud_name
                    entry_uf = (path, fn_hit)
                    uf_lst = qual_using_fn_by_q.setdefault(q_uf, [])
                    if entry_uf not in uf_lst:
                        uf_lst[:] = [e for e in uf_lst if e[0] != path]
                        uf_lst.append(entry_uf)
                    if s_path:
                        qual_using_fn_by_name.setdefault(ud_name, {})["::".join(s_path)] = uf_lst
                for ck_f in [k_c for k_c in callee_using_reach_cache if k_c[1] == ud_name]:
                    callee_using_reach_cache.pop(ck_f, None)
        return pending_count

    if len(scan_metas) > 1 and len(fn_uds_by_file) >= 2:
        max_cf_fn_passes = min(max(len(scan_metas) + 2, 4), 32)
        seen_fn_snaps: set[tuple[Any, ...]] = set()
        for _cf_f in range(max_cf_fn_passes):
            if using_budget_exceeded[0]:
                break
            rem_fn = _run_pass0c_fn_using_resolution()
            callee_using_reach_cache.clear()
            if rem_fn == 0:
                break
            cur_fn_key = tuple(
                sorted(
                    (p_k, tuple(sorted((k_f, tuple(v_f[1])) for k_f, v_f in m_f.items())))
                    for p_k, m_f in file_using_fn_decls_by_scope.items()
                )
            )
            if cur_fn_key in seen_fn_snaps:
                break
            seen_fn_snaps.add(cur_fn_key)
        else:
            if _DEGRADED_STOP_QUAL in stop_depth:
                using_budget_exceeded[0] = True
    elif fn_uds_by_file:
        _run_pass0c_fn_using_resolution()
        callee_using_reach_cache.clear()

    def _resolve_non_member_target(
        *,
        path_k: str,
        callee: str,
        is_qualified: bool,
        is_global_rooted: bool,
        q_segs: tuple[str, ...],
        at_off: int,
        b_start: int,
        enclosing_path: tuple[str, ...],
        local_using_counts: dict[str, int],
        local_ns_lookup: dict[str, list[tuple[int, tuple[str, ...]]]],
        local_ta_lookup: dict[str, list[tuple[int, str, bool, tuple[str, ...]]]],
        local_using_fn_lookup: dict[str, list[tuple[int, str]]],
        outer_match_cache: dict[str, list[str]],
        degraded_using_active: bool,
    ) -> str | None:
        if is_qualified:
            if len(q_segs) > _MAX_CONTAINER_DEPTH:
                return _DEGRADED_STOP_QUAL if _DEGRADED_STOP_QUAL in stop_depth else None
            if is_global_rooted:
                target_ns = _expand_ns_chain_from_base(
                    path_k, (), q_segs, at_off, b_start, allow_local_first=False, first_seg_is_qualified=True
                )
                if target_ns == _DEGRADED_NS_SENTINEL:
                    return _DEGRADED_STOP_QUAL if _DEGRADED_STOP_QUAL in stop_depth else None
                if target_ns is not None:
                    hit_g = _lookup_qualified_callee_in_ns(path_k, target_ns, callee, b_start)
                    if hit_g is not None:
                        return hit_g
                if q_segs:
                    r_t, r_g, r_sc = _resolve_type_expr_once(
                        path_k,
                        "::".join(q_segs),
                        True,
                        at_off,
                        b_start,
                        enclosing_path,
                        local_ns_lookup,
                        local_ta_lookup,
                        local_using_counts,
                    )
                    if r_t == _DEGRADED_STOP_QUAL:
                        return _DEGRADED_STOP_QUAL if _DEGRADED_STOP_QUAL in stop_depth else None
                    mem_hit = _lookup_member_target(r_t, r_g, r_sc, callee)
                    if mem_hit is not None:
                        return mem_hit
                return None

            # Relative qualified call (`seg0::...::callee()`): ISO C++ `[basic.lookup.unqual]` + `[namespace.udir]`!
            # 1. Function-local type / namespace bindings shadow ALL outer scopes.
            # 2. Enclosing scopes walk innermost-out (`k = len(enclosing_path)..0`), merging direct declarations AND
            #    `using namespace` imports (types + child namespaces/aliases) landing at level `k` BEFORE moving to
            #    outer level `k - 1`, rejecting ambiguity (>=2 distinct bindings) at the winning level!
            seg0 = q_segs[0] if q_segs else ""

            def _resolve_after_ns_base(base_ns: tuple[str, ...]) -> str | None:
                if base_ns == _DEGRADED_NS_SENTINEL:
                    return _DEGRADED_STOP_QUAL if _DEGRADED_STOP_QUAL in stop_depth else None
                target_ns = _expand_ns_chain_from_base(
                    path_k, base_ns, q_segs[1:], at_off, b_start, allow_local_first=False, first_seg_is_qualified=True
                )
                if target_ns == _DEGRADED_NS_SENTINEL:
                    return _DEGRADED_STOP_QUAL if _DEGRADED_STOP_QUAL in stop_depth else None
                if target_ns is not None:
                    hit_ns = _lookup_qualified_callee_in_ns(path_k, target_ns, callee, b_start)
                    if hit_ns is not None:
                        return hit_ns
                if len(q_segs) >= 2:
                    parent_ns = _expand_ns_chain_from_base(
                        path_k,
                        base_ns,
                        q_segs[1:-1],
                        at_off,
                        b_start,
                        allow_local_first=False,
                        first_seg_is_qualified=True,
                    )
                    if parent_ns == _DEGRADED_NS_SENTINEL:
                        return _DEGRADED_STOP_QUAL if _DEGRADED_STOP_QUAL in stop_depth else None
                    if parent_ns is not None:
                        q_th = _lookup_qualified_type_in_ns(path_k, parent_ns, q_segs[-1], b_start)
                        if q_th is not None:
                            if q_th[0] == _DEGRADED_STOP_QUAL:
                                return _DEGRADED_STOP_QUAL if _DEGRADED_STOP_QUAL in stop_depth else None
                            return _lookup_member_target(q_th[0], q_th[1], q_th[2], callee)
                return None

            if seg0:
                loc_ta_stk = local_ta_lookup.get(seg0)
                if loc_ta_stk:
                    while loc_ta_stk and loc_ta_stk[-1][0] <= at_off:
                        loc_ta_stk.pop()
                loc_ns_stk = local_ns_lookup.get(seg0)
                if loc_ns_stk:
                    while loc_ns_stk and loc_ns_stk[-1][0] <= at_off:
                        loc_ns_stk.pop()
                if loc_ta_stk and (not loc_ns_stk or loc_ta_stk[-1][0] <= loc_ns_stk[-1][0]):
                    _end_t, r_t, r_g, r_sc = loc_ta_stk[-1]
                    if r_t == _DEGRADED_STOP_QUAL:
                        return _DEGRADED_STOP_QUAL if _DEGRADED_STOP_QUAL in stop_depth else None
                    tgt_t = r_t if len(q_segs) == 1 else "::".join((r_t,) + q_segs[1:])
                    return _lookup_member_target(tgt_t, r_g, r_sc, callee)
                if loc_ns_stk:
                    return _resolve_after_ns_base(loc_ns_stk[-1][1])

                # Pre-bucket `using namespace` imports of `seg0` (both types and child namespaces/aliases) by LCA level!
                imp_types_by_k: dict[int, list[tuple[str, ...]]] = {}
                imp_ns_by_k: dict[int, list[tuple[str, ...]]] = {}
                saw_degraded_ns = False
                if local_using_counts or rev_ns_using or file_anon_using_raw.get(path_k):
                    reach_t0 = _get_type_using_reach(path_k, seg0, shadow_intermediate=False)
                    if reach_t0:
                        def _add_q_imp_type(ns_s: str, u_depth: int, min_edge_off: int = -1) -> None:
                            bkt_t = reach_t0.get(ns_s)
                            if not bkt_t:
                                return
                            for decl_sc, ivs_t in bkt_t.items():
                                if _is_off_in_intervals(ivs_t, b_start, min_edge_off):
                                    land_k = min(u_depth, _lca_scope_len(enclosing_path, decl_sc))
                                    lst_k = imp_types_by_k.setdefault(land_k, [])
                                    if decl_sc not in lst_k:
                                        lst_k.append(decl_sc)

                        if local_using_counts:
                            loc_d = len(enclosing_path)
                            if len(reach_t0) < len(local_using_counts):
                                for ns_k_r in reach_t0:
                                    if ns_k_r in local_using_counts:
                                        _add_q_imp_type(ns_k_r, loc_d)
                            else:
                                for u_ns in local_using_counts:
                                    _add_q_imp_type(u_ns, loc_d)
                        anon_map_q = file_anon_using_raw.get(path_k, {})
                        for k_u in range(len(enclosing_path), -1, -1):
                            sc_u = enclosing_path[:k_u]
                            if "<anon>" in sc_u:
                                for u_off, s_start, s_end, tgt_s in anon_map_q.get(sc_u, ()):
                                    if u_off < b_start and s_start <= b_start < s_end:
                                        _add_q_imp_type(tgt_s, k_u, u_off)
                            else:
                                _add_q_imp_type("::".join(sc_u), k_u)

                    ns_parents0 = (
                        all_ns_child_parents.get(seg0)
                        if len(scan_metas) > 1
                        else file_ns_child_parents.get(path_k, {}).get(seg0)
                    )
                    if ns_parents0:
                        if len(ns_parents0) == 1:
                            (p_sc0,) = ns_parents0
                            if p_sc0:
                                cand_s0: tuple[str, ...] | None = _lookup_ns_alias_in_scope(path_k, seg0, b_start, p_sc0)
                                if cand_s0 is None:
                                    cand_ch0 = p_sc0 + (seg0,)
                                    if _is_ns_path_visible_before(path_k, cand_ch0, b_start):
                                        cand_s0 = cand_ch0
                                if cand_s0 is not None:
                                    p_str0 = "::".join(p_sc0)
                                    for k_u in range(len(enclosing_path), -1, -1):
                                        loc_u = local_using_counts if k_u == len(enclosing_path) else None
                                        if _scope_reaches_ns_before(path_k, enclosing_path[:k_u], p_str0, b_start, loc_u):
                                            land_k = min(k_u, _lca_scope_len(enclosing_path, p_sc0))
                                            lst_n = imp_ns_by_k.setdefault(land_k, [])
                                            if cand_s0 not in lst_n:
                                                lst_n.append(cand_s0)
                                            break
                                    if using_budget_exceeded[0]:
                                        saw_degraded_ns = True
                        else:
                            reach_ch0 = _get_child_ns_using_reach(path_k, seg0, shadow_intermediate=False)
                            if reach_ch0:
                                def _add_q_imp_ns(ns_s: str, u_depth: int, min_edge_off: int = -1) -> None:
                                    bkt_n = reach_ch0.get(ns_s)
                                    if not bkt_n:
                                        return
                                    for cand_t, ivs_t in bkt_n.items():
                                        if _is_off_in_intervals(ivs_t, b_start, min_edge_off):
                                            orig_sc = (
                                                enclosing_path[:u_depth]
                                                if (u_depth > 0 and len(cand_t) > u_depth and cand_t[:u_depth] == enclosing_path[:u_depth])
                                                else cand_t[:-1]
                                            )
                                            land_k = min(u_depth, _lca_scope_len(enclosing_path, orig_sc))
                                            lst_n = imp_ns_by_k.setdefault(land_k, [])
                                            if cand_t not in lst_n:
                                                lst_n.append(cand_t)

                                if local_using_counts:
                                    loc_d = len(enclosing_path)
                                    for u_ns in local_using_counts:
                                        _add_q_imp_ns(u_ns, loc_d)
                                anon_map_n = file_anon_using_raw.get(path_k, {})
                                for k_u in range(len(enclosing_path), -1, -1):
                                    sc_u = enclosing_path[:k_u]
                                    if "<anon>" in sc_u:
                                        for u_off, s_start, s_end, tgt_s in anon_map_n.get(sc_u, ()):
                                            if u_off < b_start and s_start <= b_start < s_end:
                                                _add_q_imp_ns(tgt_s, k_u, u_off)
                                    else:
                                        _add_q_imp_ns("::".join(sc_u), k_u)
                            elif using_budget_exceeded[0]:
                                saw_degraded_ns = True

                # Walk enclosing scopes innermost-out, resolving at the FIRST level `k` with >=1 candidate!
                for k in range(len(enclosing_path), -1, -1):
                    encl_sc = enclosing_path[:k]
                    level_cands: list[tuple[str, Any]] = []
                    seen_t_scopes: set[tuple[str, ...]] = set()
                    seen_ns_targets: set[tuple[str, ...]] = set()

                    alias_t = _lookup_type_alias_in_scope(path_k, seg0, b_start, encl_sc)
                    if alias_t is not None:
                        level_cands.append(("type_alias", alias_t))
                        seen_t_scopes.add(encl_sc)
                    elif _has_concrete_type_in_scope(path_k, seg0, b_start, encl_sc):
                        level_cands.append(("type_concrete", encl_sc))
                        seen_t_scopes.add(encl_sc)

                    ns_al = _lookup_ns_alias_in_scope(path_k, seg0, b_start, encl_sc)
                    if ns_al is not None:
                        level_cands.append(("ns", ns_al))
                        seen_ns_targets.add(ns_al)
                    elif _is_ns_path_visible_before(path_k, encl_sc + (seg0,), b_start):
                        direct_ns_t = encl_sc + (seg0,)
                        level_cands.append(("ns", direct_ns_t))
                        seen_ns_targets.add(direct_ns_t)

                    for decl_sc in imp_types_by_k.get(k, ()):
                        if decl_sc not in seen_t_scopes:
                            seen_t_scopes.add(decl_sc)
                            level_cands.append(("type_imp", decl_sc))
                    for cand_ns_t in imp_ns_by_k.get(k, ()):
                        if cand_ns_t not in seen_ns_targets:
                            seen_ns_targets.add(cand_ns_t)
                            level_cands.append(("ns", cand_ns_t))

                    if len(level_cands) >= 2:
                        return None
                    if len(level_cands) == 1:
                        c_kind, c_val = level_cands[0]
                        if c_kind == "type_alias":
                            r_t, r_g, r_sc = c_val
                            if r_t == _DEGRADED_STOP_QUAL:
                                return _DEGRADED_STOP_QUAL if _DEGRADED_STOP_QUAL in stop_depth else None
                            tgt_t = r_t if len(q_segs) == 1 else "::".join((r_t,) + q_segs[1:])
                            return _lookup_member_target(tgt_t, r_g, r_sc, callee)
                        if c_kind == "type_concrete":
                            tgt_t = seg0 if len(q_segs) == 1 else "::".join(q_segs)
                            return _lookup_member_target(tgt_t, False, c_val, callee)
                        if c_kind == "type_imp":
                            sub_al = _lookup_type_alias_in_scope(path_k, seg0, b_start, c_val)
                            if sub_al is not None:
                                r_t, r_g, r_sc = sub_al
                            else:
                                r_t, r_g, r_sc = "::".join(c_val + (seg0,)), True, ()
                            if r_t == _DEGRADED_STOP_QUAL:
                                return _DEGRADED_STOP_QUAL if _DEGRADED_STOP_QUAL in stop_depth else None
                            tgt_t = r_t if len(q_segs) == 1 else "::".join((r_t,) + q_segs[1:])
                            return _lookup_member_target(tgt_t, r_g, r_sc, callee)
                        # c_kind == "ns"
                        return _resolve_after_ns_base(c_val)

                # Zero concrete/imported matches -> check degraded depth/budget fallback
                if _DEGRADED_STOP_QUAL in stop_depth and (
                    saw_degraded_ns
                    or using_budget_exceeded[0]
                    or degraded_using_active
                    or ("<degraded>" in local_using_counts)
                ):
                    return _DEGRADED_STOP_QUAL
            return None

        # Unqualified non-member call: check active local `using Bus::stopRadio;` first, then walk enclosing scopes
        # innermost-out merging direct visible defs, outer `using-declaration`s, and `using namespace` imports at
        # their exact LCA landing level `k` before ever moving to outer level `k - 1`!
        l_fn_stk = local_using_fn_lookup.get(callee)
        if l_fn_stk:
            while l_fn_stk and l_fn_stk[-1][0] <= at_off:
                l_fn_stk.pop()
            if l_fn_stk:
                return l_fn_stk[-1][1]

        imp_fns_by_k: dict[int, list[str]] = {}
        if not enclosing_path:
            # Fast global-scope path (`enclosing_path == ()`, preserving O(1) `outer_match_cache`!)
            cand0 = callee
            direct_u_hits: list[str] = []
            if cand0 in defs_by_qual and _is_fn_visible_before(path_k, cand0, b_start):
                direct_u_hits.append(cand0)
            u_fn0 = _lookup_using_fn_in_scope(path_k, callee, (), b_start)
            if u_fn0 is not None and u_fn0 not in direct_u_hits:
                direct_u_hits.append(u_fn0)
            if len(direct_u_hits) == 1 and not local_using_counts and not rev_ns_using and not file_anon_using_raw.get(path_k):
                return direct_u_hits[0]
            matched_via_using = list(direct_u_hits)
            if local_using_counts:
                reach = _get_callee_using_reach(path_k, callee, shadow_intermediate=False)
                if reach:
                    if len(reach) < len(local_using_counts):
                        for ns_k_r in reach:
                            if ns_k_r in local_using_counts:
                                if _collect_callee_matches_in_ns(reach, ns_k_r, b_start, matched_via_using):
                                    return None
                    else:
                        for u_ns in local_using_counts:
                            if _collect_callee_matches_in_ns(reach, u_ns, b_start, matched_via_using):
                                return None
            for q_hit in _get_outer_using_matches_for_fn(path_k, callee, b_start, enclosing_path, outer_match_cache):
                if q_hit not in matched_via_using:
                    matched_via_using.append(q_hit)
                    if len(matched_via_using) >= 2:
                        return None
            if len(matched_via_using) == 1:
                return matched_via_using[0]
            if not matched_via_using and (degraded_using_active or using_budget_exceeded[0]) and _DEGRADED_STOP_QUAL in stop_depth:
                return _DEGRADED_STOP_QUAL
            return None

        if local_using_counts or rev_ns_using or file_anon_using_raw.get(path_k):
            reach_f = _get_callee_using_reach(path_k, callee, shadow_intermediate=False)
            if reach_f:
                def _add_imp_fn_at(ns_s: str, u_depth: int, min_edge_off: int = -1) -> None:
                    bkt_f = reach_f.get(ns_s)
                    if not bkt_f:
                        return
                    for cand_q, ivs_q in bkt_f.items():
                        if _is_off_in_intervals(ivs_q, b_start, min_edge_off):
                            decl_ns_tup = tuple(cand_q.rsplit("::", 1)[0].split("::")) if "::" in cand_q else ()
                            land_k = min(u_depth, _lca_scope_len(enclosing_path, decl_ns_tup))
                            lst_f = imp_fns_by_k.setdefault(land_k, [])
                            if cand_q not in lst_f:
                                lst_f.append(cand_q)

                if local_using_counts:
                    loc_d = len(enclosing_path)
                    if len(reach_f) < len(local_using_counts):
                        for ns_k_r in reach_f:
                            if ns_k_r in local_using_counts:
                                _add_imp_fn_at(ns_k_r, loc_d)
                    else:
                        for u_ns in local_using_counts:
                            _add_imp_fn_at(u_ns, loc_d)
                anon_map_f = file_anon_using_raw.get(path_k, {})
                for k_u in range(len(enclosing_path), -1, -1):
                    sc_u = enclosing_path[:k_u]
                    if "<anon>" in sc_u:
                        for u_off, s_start, s_end, tgt_s in anon_map_f.get(sc_u, ()):
                            if u_off < b_start and s_start <= b_start < s_end:
                                _add_imp_fn_at(tgt_s, k_u, u_off)
                    else:
                        _add_imp_fn_at("::".join(sc_u), k_u)

        for k in range(len(enclosing_path), -1, -1):
            encl_sc = enclosing_path[:k]
            level_fns: list[str] = []
            cand = "::".join(encl_sc + (callee,))
            if cand in defs_by_qual and _is_fn_visible_before(path_k, cand, b_start):
                level_fns.append(cand)
            u_fn_hit = _lookup_using_fn_in_scope(path_k, callee, encl_sc, b_start)
            if u_fn_hit is not None and u_fn_hit not in level_fns:
                level_fns.append(u_fn_hit)
            for q_imp in imp_fns_by_k.get(k, ()):
                if q_imp not in level_fns:
                    level_fns.append(q_imp)
            if len(level_fns) >= 2:
                return None
            if len(level_fns) == 1:
                return level_fns[0]
        if (degraded_using_active or using_budget_exceeded[0]) and _DEGRADED_STOP_QUAL in stop_depth:
            return _DEGRADED_STOP_QUAL
        return None

    # Stage 1: Collect raw call sites per function & gather every receiver identifier referenced per file (O(N))
    # Raw call entry: (callee, abs_off, ln, col, is_member, recv_word, is_qualified, is_global_rooted, q_segs)
    RawCallSite = tuple[str, int, int, int, bool, str, bool, bool, tuple[str, ...]]
    staged_spans: list[
        tuple[
            dict[str, Any],
            int,
            int,
            int,
            tuple[str, ...],
            list[int],
            list[tuple[int, int] | None],
            dict[int, int],
            list[int],
            list[tuple[int, int] | None],
            dict[int, int],
            dict[int, int],
            dict[int, int],
            set[str],
            list[RawCallSite],
        ]
    ] = []
    file_needed_recvs: dict[str, set[str]] = {}

    for meta, b_start, b_end, _kind, def_id, _qual_name, enclosing_path in span_records:
        path = meta["path"]
        ft = meta["full_text"]
        active_lines = meta["active_lines"]
        line_offsets = meta["line_offsets"]
        excl_starts = excluded_starts_by_file[path]
        excl_spans = excluded_spans_by_file[path]

        body_start_inner = b_start + 1
        body_end_inner = max(body_start_inner, b_end - 1)
        body_slice = ft[body_start_inner:body_end_inner]
        block_pos, block_spans, brace_match_local = _build_nested_span_index(
            ft, b_start, b_end, "{", "}", strict_inside=False
        )
        paren_pos, paren_spans, paren_match_local = _build_nested_span_index(
            ft, body_start_inner, body_end_inner, "(", ")", strict_inside=True
        )
        paren_close_to_open: dict[int, int] = {v: k for k, v in paren_match_local.items()}
        bracket_open_to_close: dict[int, int] = {}
        bracket_close_to_open: dict[int, int] = {}
        sq_stk: list[int] = []
        for pos in range(body_start_inner, body_end_inner):
            ch_sq = ft[pos]
            if ch_sq == "[":
                sq_stk.append(pos)
            elif ch_sq == "]" and sq_stk:
                op_sq = sq_stk.pop()
                bracket_open_to_close[op_sq] = pos
                bracket_close_to_open[pos] = op_sq

        needed_recvs: set[str] = set()
        raw_calls: list[RawCallSite] = []
        file_deg_aliases = file_degraded_alias_names.get(path, set())
        allow_degraded_probe = bool(
            has_degraded_wifi_stop or has_any_degraded_alias or has_any_degraded_using
        )
        local_alias_names_stage1: set[str] = set()
        has_local_using_stage1 = False
        if allow_degraded_probe and "namespace" in body_slice:
            for am_s1 in _NS_ALIAS_SIMPLE_RE.finditer(body_slice):
                local_alias_names_stage1.add(am_s1.group(1))
            if _USING_NS_DIRECTIVE_RE.search(body_slice):
                has_local_using_stage1 = True
        local_skips_s1 = local_tag_skip_spans_by_fn.get((path, def_id))
        local_lam_names_s1 = local_lambda_var_names_by_fn.get((path, def_id))
        for cm in _FUNC_CALL_SITE_RE.finditer(body_slice):
            callee = cm.group(1)
            if callee in _ISO_CPP20_KEYWORDS or callee in _EXCLUDED_HELPER_CALLEES:
                continue
            in_known_callees = callee in short_to_quals or (local_lam_names_s1 is not None and callee in local_lam_names_s1)
            if not in_known_callees and not allow_degraded_probe:
                continue
            abs_off = body_start_inner + cm.start(1)
            if local_skips_s1 and any(sk_s <= abs_off < sk_e for sk_s, sk_e in local_skips_s1):
                continue
            if _is_in_excluded(abs_off, excl_starts, excl_spans):
                continue
            ln, col = _offset_to_line_col(abs_off, line_offsets)
            if active_lines[ln - 1].lstrip().startswith("#"):
                continue
            prev_word, _ = _read_word_backward(ft, abs_off - 1)
            if prev_word in _DECL_BEFORE_CALLEE_WORDS:
                continue
            open_paren_off = body_start_inner + cm.end() - 1
            close_paren_off = paren_match_local.get(open_paren_off)
            if close_paren_off is not None:
                after_p = close_paren_off + 1
                while after_p < body_end_inner and ft[after_p].isspace():
                    after_p += 1
                if after_p < body_end_inner and ft[after_p] == "{":
                    continue

            is_member = False
            recv_word = ""
            is_qualified = False
            is_global_rooted = False
            q_segs: tuple[str, ...] = ()
            k = abs_off - 1
            while k >= body_start_inner and ft[k].isspace():
                k -= 1
            if k >= body_start_inner and ft[k] == ".":
                recv_word, is_qualified, is_global_rooted, q_segs = _read_member_receiver(
                    ft, k - 1, body_start_inner, bracket_close_to_open
                )
                if recv_word in _CORE_OBJECT_RECEIVERS:
                    continue
                is_member = True
            elif k >= body_start_inner + 1 and ft[k] == ">" and ft[k - 1] == "-":
                recv_word, is_qualified, is_global_rooted, q_segs = _read_member_receiver(
                    ft, k - 2, body_start_inner, bracket_close_to_open
                )
                if recv_word in _CORE_OBJECT_RECEIVERS:
                    continue
                is_member = True

            if not is_member:
                is_qualified, is_global_rooted, q_list, _ = _read_qualified_prefix_backward(ft, abs_off - 1)
                q_segs = tuple(q_list)
            elif recv_word and recv_word != "this":
                if in_known_callees:
                    needed_recvs.add(recv_word)

            if not in_known_callees:
                is_depth_uncertain = (
                    (
                        is_qualified
                        and (
                            len(q_segs) > _MAX_CONTAINER_DEPTH
                            or has_any_degraded_using
                            or has_local_using_stage1
                            or any(
                                s in file_deg_aliases
                                or s in local_alias_names_stage1
                                or s in ns_reaches_degraded_names
                                for s in q_segs
                            )
                        )
                    )
                    or (not is_member and not is_qualified and (has_any_degraded_using or has_local_using_stage1))
                )
                if not is_depth_uncertain:
                    continue

            raw_calls.append((callee, abs_off, ln, col, is_member, recv_word, is_qualified, is_global_rooted, q_segs))

        # Capture parenthesized direct calls `(off)()`, `((off))()`, `(::doStop)()` missed by `ident(` regex!
        if ")" in body_slice and "(" in body_slice and (short_to_quals or local_lam_names_s1):
            added_paren_call = False
            for pm_c in _PAREN_CALL_GAP_RE.finditer(body_slice):
                rp_abs = body_start_inner + pm_c.start()
                call_lp_abs = body_start_inner + pm_c.end() - 1
                if local_skips_s1 and any(sk_s <= rp_abs < sk_e for sk_s, sk_e in local_skips_s1):
                    continue
                if _is_in_excluded(rp_abs, excl_starts, excl_spans):
                    continue
                cur_rp = rp_abs
                inner_lo = -1
                inner_hi = -1
                outer_lp = -1
                while True:
                    op_p = paren_close_to_open.get(cur_rp, -1)
                    if op_p < body_start_inner:
                        outer_lp = -1
                        break
                    outer_lp = op_p
                    lo_t = op_p + 1
                    hi_t = cur_rp
                    while lo_t < hi_t and ft[lo_t].isspace():
                        lo_t += 1
                    while hi_t > lo_t and ft[hi_t - 1].isspace():
                        hi_t -= 1
                    if lo_t < hi_t and ft[lo_t] == "(" and ft[hi_t - 1] == ")" and paren_match_local.get(lo_t) == hi_t - 1:
                        cur_rp = hi_t - 1
                        continue
                    inner_lo, inner_hi = lo_t, hi_t
                    break
                if outer_lp < body_start_inner or inner_lo < 0 or inner_lo >= inner_hi:
                    continue
                k_before = outer_lp - 1
                while k_before >= body_start_inner and ft[k_before].isspace():
                    k_before -= 1
                if k_before >= body_start_inner:
                    ch_kb = ft[k_before]
                    if ch_kb == ")":
                        hdr_lp = paren_close_to_open.get(k_before, -1)
                        if hdr_lp < body_start_inner:
                            continue
                        kh = hdr_lp - 1
                        while kh >= body_start_inner and ft[kh].isspace():
                            kh -= 1
                        kw_hdr, _ = _read_word_backward(ft, kh)
                        if kw_hdr not in ("if", "while", "for", "switch", "catch", "constexpr"):
                            continue
                    elif ch_kb.isalnum() or ch_kb == "_" or ch_kb in ("]", ">"):
                        bw_pre, _ = _read_word_backward(ft, k_before)
                        if bw_pre not in _LAMBDA_INTRO_PREV_KEYWORDS:
                            continue
                close_call_p = paren_match_local.get(call_lp_abs)
                if close_call_p is not None:
                    ap_c = close_call_p + 1
                    while ap_c < body_end_inner and ft[ap_c].isspace():
                        ap_c += 1
                    if ap_c < body_end_inner and ft[ap_c] == "{":
                        continue
                inner_txt = ft[inner_lo:inner_hi]
                if not _QUAL_IDENT_FULL_RE.fullmatch(inner_txt):
                    continue
                is_gr_p = inner_txt.startswith("::")
                parts_p = [seg.strip() for seg in inner_txt.split("::") if seg.strip()]
                if not parts_p:
                    continue
                callee_p = parts_p[-1]
                if callee_p in _ISO_CPP20_KEYWORDS or callee_p in _EXCLUDED_HELPER_CALLEES:
                    continue
                if callee_p not in short_to_quals and not (local_lam_names_s1 and callee_p in local_lam_names_s1):
                    continue
                is_qual_p = is_gr_p or len(parts_p) > 1
                q_segs_p = tuple(parts_p[:-1])
                ln_p, col_p = _offset_to_line_col(outer_lp, line_offsets)
                if active_lines[ln_p - 1].lstrip().startswith("#"):
                    continue
                raw_calls.append((callee_p, outer_lp, ln_p, col_p, False, "", is_qual_p, is_gr_p, q_segs_p))
                added_paren_call = True
            if added_paren_call:
                raw_calls.sort(key=lambda r: r[1])

        if needed_recvs:
            file_needed_recvs.setdefault(path, set()).update(needed_recvs)
        staged_spans.append(
            (
                meta,
                b_start,
                b_end,
                def_id,
                enclosing_path,
                block_pos,
                block_spans,
                brace_match_local,
                paren_pos,
                paren_spans,
                paren_match_local,
                bracket_open_to_close,
                bracket_close_to_open,
                needed_recvs,
                raw_calls,
            )
        )

    # Stage 1b: Single O(file_len) scan of `outer_masked` per file, indexing outer receiver declarations by
    # `(var_name, scope_path)` -> `(sorted_v_offs, resolved_types)` for O(log D) lookup (including cross-file
    # receiver variables and cross-file receiver `using-declaration` chains, zero O(N^2) scans!).
    file_outer_decls_by_scope: dict[
        str, dict[tuple[str, tuple[str, ...]], tuple[list[int], list[tuple[str, bool, tuple[str, ...]]]]]
    ] = {}
    file_outer_decl_scopes_by_name: dict[str, dict[str, set[tuple[str, ...]]]] = {}
    qual_outer_decls_by_q: dict[str, list[tuple[str, tuple[str, bool, tuple[str, ...]]]]] = {}
    qual_outer_decls_by_name: dict[str, dict[str, list[tuple[str, tuple[str, bool, tuple[str, ...]]]]]] = {}
    all_needed_recvs: set[str] = set().union(*file_needed_recvs.values()) if file_needed_recvs else set()
    stage1b_targets: list[tuple[str, set[str]]] = (
        [(m["path"], all_needed_recvs) for m in scan_metas]
        if (len(scan_metas) > 1 and all_needed_recvs)
        else list(file_needed_recvs.items())
    )
    for path, needed in stage1b_targets:
        if not needed:
            continue
        outer_masked = file_outer_text[path]
        c_pos_o, c_vals_o = file_container_idx[path]
        n_outer = len(outer_masked)
        root_c_o: tuple[int, int, tuple[str, ...]] = (0, n_outer, ())
        outer_sq_open: dict[int, int] = {}
        outer_sq_close: dict[int, int] = {}
        outer_p_open: dict[int, int] = {}
        outer_b_open: dict[int, int] = {}
        o_sq_stk: list[int] = []
        o_p_stk: list[int] = []
        o_b_stk: list[int] = []
        for o_pos, o_ch in enumerate(outer_masked):
            if o_ch == "[":
                o_sq_stk.append(o_pos)
            elif o_ch == "]" and o_sq_stk:
                op = o_sq_stk.pop()
                outer_sq_open[op] = o_pos
                outer_sq_close[o_pos] = op
            elif o_ch == "(":
                o_p_stk.append(o_pos)
            elif o_ch == ")" and o_p_stk:
                outer_p_open[o_p_stk.pop()] = o_pos
            elif o_ch == "{":
                o_b_stk.append(o_pos)
            elif o_ch == "}" and o_b_stk:
                outer_b_open[o_b_stk.pop()] = o_pos
        decls_by_scope: dict[tuple[str, tuple[str, ...]], tuple[list[int], list[tuple[str, bool, tuple[str, ...]]]]] = {}
        decl_scopes_by_n: dict[str, set[tuple[str, ...]]] = {}
        # Support outer trailing declarators (`struct Radio { ... } radio;` AND anonymous `struct { ... } radio;`)!
        if "struct" in outer_masked or "class" in outer_masked or "union" in outer_masked:
            for tm_o in _LOCAL_TAG_HDR_RE.finditer(outer_masked):
                prev_kw_o, _ = _read_word_backward(outer_masked, tm_o.start() - 1)
                if prev_kw_o == "typedef":
                    continue
                po = tm_o.end()
                while po < n_outer and outer_masked[po].isspace():
                    po += 1
                t_name_o = ""
                mn_o = _IDENT_AT_RE.match(outer_masked, po)
                if mn_o and mn_o.group(0) not in _ISO_CPP20_KEYWORDS:
                    t_name_o = mn_o.group(0)
                    po = mn_o.end()
                while po < n_outer and outer_masked[po] not in ("{", ";"):
                    if outer_masked[po] == "<":
                        gt_o = _skip_template_angle_forward(outer_masked, po)
                        if gt_o < 0 or gt_o >= n_outer:
                            po = n_outer
                            break
                        po = gt_o + 1
                        continue
                    po += 1
                if po >= n_outer or outer_masked[po] != "{":
                    continue
                cb_o = outer_b_open.get(po)
                if cb_o is None or cb_o >= n_outer:
                    continue
                trail_o = _extract_trailing_tag_declarators(
                    outer_masked, cb_o, n_outer, brace_match=outer_b_open, paren_match=outer_p_open, bracket_match=outer_sq_open
                )
                if not trail_o:
                    continue
                _ts_o, _te_o, s_path_o = _lookup_container_span(tm_o.start(), c_pos_o, c_vals_o, root_c_o)
                tag_type_o = t_name_o or f"<anon_tag:{path}:{po}>"
                res_tag_o = (tag_type_o, False, s_path_o)
                for v_off_o, v_name_o in trail_o:
                    if v_name_o not in needed:
                        continue
                    key_do = (v_name_o, s_path_o)
                    bkt_o = decls_by_scope.get(key_do)
                    if bkt_o is None:
                        decls_by_scope[key_do] = ([v_off_o], [res_tag_o])
                    else:
                        ins_o = bisect.bisect_right(bkt_o[0], v_off_o)
                        bkt_o[0].insert(ins_o, v_off_o)
                        bkt_o[1].insert(ins_o, res_tag_o)
                    if s_path_o and "<anon>" not in s_path_o:
                        decl_scopes_by_n.setdefault(v_name_o, set()).add(s_path_o)
                    if t_name_o and "<anon>" not in s_path_o:
                        q_vo = "::".join(s_path_o + (v_name_o,)) if s_path_o else v_name_o
                        entry_vo = (path, res_tag_o)
                        vo_lst = qual_outer_decls_by_q.setdefault(q_vo, [])
                        if entry_vo not in vo_lst:
                            vo_lst[:] = [e for e in vo_lst if e[0] != path]
                            vo_lst.append(entry_vo)
                        if s_path_o:
                            qual_outer_decls_by_name.setdefault(v_name_o, {})["::".join(s_path_o)] = vo_lst
        p_depth = 0
        scan_pos = 0
        for im in _IDENT_AT_RE.finditer(outer_masked):
            w_out = im.group(0)
            if w_out not in needed:
                continue
            v_off = im.start()
            while scan_pos < v_off:
                c_ch = outer_masked[scan_pos]
                if c_ch == "(":
                    p_depth += 1
                elif c_ch == ")":
                    p_depth = max(0, p_depth - 1)
                scan_pos += 1
            if p_depth != 0:
                continue
            parsed = _scan_receiver_decl_before(
                outer_masked,
                v_off,
                im.end(),
                allow_param_boundary=False,
                base_off=0,
                bracket_open_to_close=outer_sq_open,
                bracket_close_to_open=outer_sq_close,
                paren_open_to_close=outer_p_open,
            )
            if parsed is not None:
                _s_start, _s_end, s_path = _lookup_container_span(v_off, c_pos_o, c_vals_o, root_c_o)
                resolved_out = _resolve_type_expr_once(path, parsed[0], parsed[1], v_off, v_off, s_path)
                key_d = (w_out, s_path)
                bkt = decls_by_scope.get(key_d)
                if bkt is None:
                    decls_by_scope[key_d] = ([v_off], [resolved_out])
                else:
                    ins_d = bisect.bisect_right(bkt[0], v_off)
                    bkt[0].insert(ins_d, v_off)
                    bkt[1].insert(ins_d, resolved_out)
                if s_path and "<anon>" not in s_path:
                    decl_scopes_by_n.setdefault(w_out, set()).add(s_path)
                if "<anon>" not in s_path:
                    q_v = "::".join(s_path + (w_out,)) if s_path else w_out
                    entry_v = (path, resolved_out)
                    v_lst = qual_outer_decls_by_q.setdefault(q_v, [])
                    if entry_v not in v_lst:
                        v_lst[:] = [e for e in v_lst if e[0] != path]
                        v_lst.append(entry_v)
                    if s_path:
                        qual_outer_decls_by_name.setdefault(w_out, {})["::".join(s_path)] = v_lst
        file_outer_decls_by_scope[path] = decls_by_scope
        file_outer_decl_scopes_by_name[path] = decl_scopes_by_n

    def _get_var_using_reach(
        path_k: str, var_name: str, *, shadow_intermediate: bool = True
    ) -> dict[str, dict[tuple[str, ...], list[tuple[int, int]]]]:
        """Lazily compute `{ns_str: {decl_scope: [(start_off, block_off), ...]}}` for outer receiver `var_name`,
        preserving exact disjoint visibility intervals and strict O(occurrences of `var_name`) seeding."""
        ck = (path_k, var_name, shadow_intermediate)
        cached = var_using_reach_cache.get(ck)
        if cached is not None:
            return cached
        if using_budget_exceeded[0]:
            return {}
        reach: dict[str, dict[tuple[str, ...], list[tuple[int, int]]]] = {}
        queue: list[tuple[str, tuple[str, ...], int, int]] = []
        decls_map = file_outer_decls_by_scope.get(path_k, {})
        direct_var_first_off: dict[str, int] = {}
        for sc_t in file_outer_decl_scopes_by_name.get(path_k, {}).get(var_name, ()):
            d_e = decls_map.get((var_name, sc_t))
            if not d_e or not d_e[0]:
                continue
            sc_str = "::".join(sc_t)
            first_v = d_e[0][0]
            direct_var_first_off[sc_str] = first_v
            bkt_v = reach.setdefault(sc_str, {})
            changed_v, stored_v = _insert_reach_interval(bkt_v, sc_t, first_v, _INF_OFF)
            if changed_v and stored_v is not None and sc_str in rev_ns_using:
                queue.append((sc_str, sc_t, stored_v[0], stored_v[1]))
        if len(scan_metas) > 1:
            for sc_str, entries_v in qual_outer_decls_by_name.get(var_name, {}).items():
                if not any(dp != path_k for dp, _ in entries_v):
                    continue
                sc_t = tuple(sc_str.split("::"))
                prev_dv = direct_var_first_off.get(sc_str)
                if prev_dv is None or -1 < prev_dv:
                    direct_var_first_off[sc_str] = -1
                bkt_v = reach.setdefault(sc_str, {})
                changed_v, stored_v = _insert_reach_interval(bkt_v, sc_t, -1, _INF_OFF)
                if changed_v and stored_v is not None and sc_str in rev_ns_using:
                    queue.append((sc_str, sc_t, stored_v[0], stored_v[1]))
        q_i = 0
        while q_i < len(queue):
            bfs_steps[0] += 1
            if bfs_steps[0] > _MAX_USING_BFS_STEPS:
                using_budget_exceeded[0] = True
                break
            cur_ns, decl_sc, cur_start, cur_block = queue[q_i]
            q_i += 1
            cur_bkt = reach.get(cur_ns)
            if cur_bkt is None:
                continue
            cur_ivs = cur_bkt.get(decl_sc)
            if not cur_ivs or not any(es <= cur_start and eb >= cur_block for es, eb in cur_ivs):
                continue
            rev_edges = rev_ns_using.get(cur_ns, ())
            bfs_steps[0] += len(rev_edges)
            if bfs_steps[0] > _MAX_USING_BFS_STEPS:
                using_budget_exceeded[0] = True
                break
            for e_path, e_off, src_ns in rev_edges:
                eff_e = e_off if e_path == path_k else -1
                nxt_start = max(cur_start, eff_e)
                nxt_block = cur_block
                if shadow_intermediate and src_ns:
                    d_off = direct_var_first_off.get(src_ns)
                    if d_off is not None and decl_sc != tuple(src_ns.split("::")):
                        nxt_block = min(nxt_block, d_off)
                if nxt_start >= nxt_block:
                    continue
                bkt = reach.setdefault(src_ns, {})
                changed, stored = _insert_reach_interval(bkt, decl_sc, nxt_start, nxt_block)
                if changed and stored is not None and src_ns in rev_ns_using:
                    queue.append((src_ns, decl_sc, stored[0], stored[1]))
        var_using_reach_cache[ck] = reach
        return reach

    def _lookup_outer_decl_in_scope(
        path_k: str,
        var_name: str,
        target_scope: tuple[str, ...],
        cutoff_off: int,
        *,
        is_qualified_lookup: bool = True,
    ) -> tuple[str, bool, tuple[str, ...]] | None:
        entry = file_outer_decls_by_scope.get(path_k, {}).get((var_name, target_scope))
        if entry is not None:
            offs, vals = entry
            idx_d = bisect.bisect_left(offs, cutoff_off) - 1
            if idx_d >= 0:
                return vals[idx_d]
        if len(scan_metas) > 1 and "<anon>" not in target_scope:
            q_v = "::".join(target_scope + (var_name,)) if target_scope else var_name
            for decl_p, v_val in qual_outer_decls_by_q.get(q_v, ()):
                if decl_p != path_k:
                    return v_val
        if "<anon>" not in target_scope:
            ns_str = "::".join(target_scope)
            reach = _get_var_using_reach(path_k, var_name, shadow_intermediate=is_qualified_lookup)
            bkt = reach.get(ns_str)
            if bkt:
                hits = [sc_t for sc_t, ivs_t in bkt.items() if _is_off_in_intervals(ivs_t, cutoff_off)]
                if len(hits) == 1:
                    sub_e = file_outer_decls_by_scope.get(path_k, {}).get((var_name, hits[0]))
                    if sub_e is not None:
                        s_offs, s_vals = sub_e
                        s_idx = bisect.bisect_left(s_offs, cutoff_off) - 1
                        if s_idx >= 0:
                            return s_vals[s_idx]
                    if len(scan_metas) > 1:
                        q_sub = "::".join(hits[0] + (var_name,))
                        for decl_p, v_val in qual_outer_decls_by_q.get(q_sub, ()):
                            if decl_p != path_k:
                                return v_val
        return None

    # Propagate RELEVANT outer receiver variable `using-declaration`s (`ud_name in needed`) to a bounded cross-file
    # fixed point (skipping already-resolved entries on re-passes; unrelated `using`s consume 0 budget steps!).
    var_uds_by_file: dict[str, list[tuple[tuple[str, ...], int, tuple[str, ...], str]]] = {}
    if all_needed_recvs:
        for path, _u_dirs, _a_dirs, _ta_dirs, ud_dirs in raw_file_directives:
            if using_budget_exceeded[0]:
                break
            needed = all_needed_recvs if len(scan_metas) > 1 else file_needed_recvs.get(path, set())
            if not needed or not ud_dirs:
                continue
            v_list_f: list[tuple[tuple[str, ...], int, tuple[str, ...], str]] = []
            for _s_start, _s_end, s_path, ud_off, ud_is_g, ud_q_segs, ud_name in ud_dirs:
                if ud_name not in needed or ud_q_segs == _DEGRADED_NS_SENTINEL:
                    continue
                target_ns = _resolve_outer_ud_target_ns_cached(path, ud_off, s_path, ud_is_g, ud_q_segs)
                if target_ns is not None and target_ns != _DEGRADED_NS_SENTINEL:
                    v_list_f.append((s_path, ud_off, target_ns, ud_name))
            if v_list_f:
                var_uds_by_file[path] = v_list_f

    resolved_var_ud_items: set[tuple[str, int]] = set()

    def _run_stage1b_var_using_propagation() -> int:
        pending_v = 0
        for path, var_uds in var_uds_by_file.items():
            decls_map = file_outer_decls_by_scope.setdefault(path, {})
            decl_scopes_by_n = file_outer_decl_scopes_by_name.setdefault(path, {})
            for idx_vu, (s_path, ud_off, target_ns, ud_name) in enumerate(var_uds):
                item_vk = (path, idx_vu)
                if item_vk in resolved_var_ud_items:
                    continue
                bfs_steps[0] += 1
                if bfs_steps[0] > _MAX_USING_BFS_STEPS:
                    using_budget_exceeded[0] = True
                    return pending_v
                v_hit = _lookup_outer_decl_in_scope(path, ud_name, target_ns, ud_off, is_qualified_lookup=True)
                if v_hit is None:
                    pending_v += 1
                    continue
                resolved_var_ud_items.add(item_vk)
                key_d = (ud_name, s_path)
                bkt_d = decls_map.get(key_d)
                if bkt_d is None:
                    decls_map[key_d] = ([ud_off], [v_hit])
                else:
                    ins_i = bisect.bisect_right(bkt_d[0], ud_off)
                    if ins_i > 0 and bkt_d[0][ins_i - 1] == ud_off:
                        bkt_d[1][ins_i - 1] = v_hit
                    else:
                        bkt_d[0].insert(ins_i, ud_off)
                        bkt_d[1].insert(ins_i, v_hit)
                if s_path and "<anon>" not in s_path:
                    decl_scopes_by_n.setdefault(ud_name, set()).add(s_path)
                if "<anon>" not in s_path:
                    q_v = "::".join(s_path + (ud_name,)) if s_path else ud_name
                    entry_v = (path, v_hit)
                    v_lst = qual_outer_decls_by_q.setdefault(q_v, [])
                    if entry_v not in v_lst:
                        v_lst[:] = [e for e in v_lst if e[0] != path]
                        v_lst.append(entry_v)
                    if s_path:
                        qual_outer_decls_by_name.setdefault(ud_name, {})["::".join(s_path)] = v_lst
                var_using_reach_cache.pop((path, ud_name, True), None)
                var_using_reach_cache.pop((path, ud_name, False), None)
        return pending_v

    if all_needed_recvs and len(scan_metas) > 1 and len(var_uds_by_file) >= 2:
        max_cf_var_passes = min(max(len(scan_metas) + 2, 4), 32)
        seen_var_snaps: set[tuple[Any, ...]] = set()
        for _cf_v in range(max_cf_var_passes):
            if using_budget_exceeded[0]:
                break
            rem_v = _run_stage1b_var_using_propagation()
            var_using_reach_cache.clear()
            if rem_v == 0:
                break
            cur_var_key = tuple(
                sorted(
                    (p_k, tuple(sorted((k_v, tuple(v_v[1])) for k_v, v_v in m_v.items())))
                    for p_k, m_v in file_outer_decls_by_scope.items()
                )
            )
            if cur_var_key in seen_var_snaps:
                break
            seen_var_snaps.add(cur_var_key)
        else:
            if _DEGRADED_STOP_QUAL in stop_depth:
                using_budget_exceeded[0] = True
    elif var_uds_by_file:
        _run_stage1b_var_using_propagation()
        var_using_reach_cache.clear()

    # Stage 2: Strict O(N) forward LIFO resolution per function body (zero O(F * A) outer-alias loops!)
    # Entry: (resolved_target_qual, callee_short, abs_off, ln, col)
    span_calls: dict[tuple[str, int], list[tuple[str, str, int, int, int]]] = {}
    for (
        meta,
        b_start,
        b_end,
        def_id,
        enclosing_path,
        block_pos,
        block_spans,
        brace_match_local,
        paren_pos,
        paren_spans,
        paren_match_local,
        bracket_open_to_close,
        bracket_close_to_open,
        needed_recvs,
        raw_calls,
    ) in staged_spans:
        path = meta["path"]
        fn_block_idx_cache[(path, def_id)] = _make_wifi_block_index(
            meta["full_text"], b_start, b_end, block_pos, block_spans, brace_match_local, paren_match_local
        )
        iife_calls_fn = iife_calls_by_fn.get((path, def_id))
        if not raw_calls and not iife_calls_fn:
            span_calls[(path, def_id)] = []
            continue
        if not raw_calls and iife_calls_fn:
            span_calls[(path, def_id)] = list(iife_calls_fn)
            continue
        ft = meta["full_text"]
        body_start_inner = b_start + 1
        body_end_inner = max(body_start_inner, b_end - 1)
        body_slice = ft[body_start_inner:body_end_inner]
        default_blk = (b_start, max(b_start, b_end - 1))
        ctrl_end_cache: dict[int, int] = {}

        has_non_member_calls = any(not c[4] for c in raw_calls)
        has_qual_non_member = any((not c[4]) and c[6] for c in raw_calls)
        has_unqual_non_member = any((not c[4]) and (not c[6]) for c in raw_calls)

        # Record local scoped directives (`using namespace`, `namespace Alias = ...`, `using`/`typedef` type aliases)
        local_using_ns: list[tuple[int, int, bool, tuple[str, ...]]] = []
        local_using_decls: list[tuple[int, int, bool, tuple[str, ...], str]] = []
        if (needed_recvs or has_non_member_calls) and "using" in body_slice:
            for um in _USING_NS_DIRECTIVE_RE.finditer(body_slice):
                u_off = body_start_inner + um.start()
                _blk_s, blk_e = _lookup_nested_span(u_off, block_pos, block_spans) or default_blk
                u_is_g = bool(um.group(1))
                if um.group(2).count("::") >= _MAX_CONTAINER_DEPTH:
                    local_using_ns.append((u_off, blk_e + 1, u_is_g, _DEGRADED_NS_SENTINEL))
                    continue
                u_segs = tuple(s.strip() for s in um.group(2).split("::") if s.strip())
                if u_segs:
                    local_using_ns.append((u_off, blk_e + 1, u_is_g, u_segs))
            for ud_rel_off, ud_body in _iter_using_decl_stmts(body_slice):
                ud_off = body_start_inner + ud_rel_off
                _blk_s, blk_e = _lookup_nested_span(ud_off, block_pos, block_spans) or default_blk
                for ud_is_g, ud_q_segs, ud_name in _extract_using_decl_items(ud_body):
                    local_using_decls.append((ud_off, blk_e + 1, ud_is_g, ud_q_segs, ud_name))

        local_aliases: list[tuple[int, int, str, bool, tuple[str, ...]]] = []
        if needed_recvs or has_non_member_calls:
            for am in _NS_ALIAS_SIMPLE_RE.finditer(body_slice):
                a_off = body_start_inner + am.start()
                _blk_s, blk_e = _lookup_nested_span(a_off, block_pos, block_spans) or default_blk
                t_is_g = bool(am.group(2))
                if am.group(3).count("::") >= _MAX_CONTAINER_DEPTH:
                    local_aliases.append((a_off, blk_e + 1, am.group(1), t_is_g, _DEGRADED_NS_SENTINEL))
                    continue
                t_segs = tuple(s.strip() for s in am.group(3).split("::") if s.strip())
                if t_segs:
                    local_aliases.append((a_off, blk_e + 1, am.group(1), t_is_g, t_segs))

        local_type_aliases: list[tuple[int, int, str, str, bool]] = []
        if needed_recvs or has_qual_non_member:
            for um in _USING_TYPE_ALIAS_RE.finditer(body_slice):
                a_name = um.group(1)
                if a_name in _ISO_CPP20_KEYWORDS:
                    continue
                parsed_ta = _parse_simple_type_alias_target(um.group(2))
                if parsed_ta is not None:
                    t_off = body_start_inner + um.start()
                    _blk_s, blk_e = _lookup_nested_span(t_off, block_pos, block_spans) or default_blk
                    local_type_aliases.append((t_off, blk_e + 1, a_name, parsed_ta[0], parsed_ta[1]))
            for tdm in _TYPEDEF_TYPE_ALIAS_RE.finditer(body_slice):
                pair = _extract_typedef_alias_pair(tdm.group(1))
                if pair is not None:
                    t_off = body_start_inner + tdm.start()
                    _blk_s, blk_e = _lookup_nested_span(t_off, block_pos, block_spans) or default_blk
                    local_type_aliases.append((t_off, blk_e + 1, pair[0], pair[1], pair[2]))
            for lt_bind in local_tag_bindings_by_fn.get((path, def_id), ()):
                local_type_aliases.append(lt_bind)
            owner_tag_info = local_method_owner_tag.get((path, def_id))
            if owner_tag_info is not None:
                local_type_aliases.append((b_start, b_end, owner_tag_info[0], owner_tag_info[1], True))
            local_type_aliases.sort(key=lambda item: item[0])

        # Pre-index local, parameter, and visible outer receiver declarations ONCE per function (O(body_len)),
        # binding EVERY local type/namespace alias transitively at its OWN declaration offset!
        local_decls_by_var: dict[str, list[tuple[int, int, tuple[str, bool, tuple[str, ...]]]]] = {}
        param_decls: dict[str, tuple[str, bool, tuple[str, ...]]] = {}
        outer_decls_for_fn: dict[str, tuple[str, bool, tuple[str, ...]]] = {}
        if needed_recvs:
            for lt_v_off, lt_v_end, lt_v_name, lt_v_res in local_tag_var_decls_by_fn.get((path, def_id), ()):
                if lt_v_name in needed_recvs:
                    local_decls_by_var.setdefault(lt_v_name, []).append((lt_v_off, lt_v_end, lt_v_res))
            da_cur = 0
            da_by_name: dict[str, list[tuple[int, tuple[str, ...]]]] = {}
            du_cur = 0
            du_active: list[tuple[int, str]] = []
            du_active_counts: dict[str, int] = {}
            dta_cur = 0
            dta_by_name: dict[str, list[tuple[int, str, bool, tuple[str, ...]]]] = {}
            dud_cur = 0
            for im in _IDENT_AT_RE.finditer(body_slice):
                w = im.group(0)
                if w not in needed_recvs:
                    continue
                parsed = _scan_receiver_decl_before(
                    body_slice,
                    im.start(),
                    im.end(),
                    allow_param_boundary=False,
                    base_off=body_start_inner,
                    bracket_open_to_close=bracket_open_to_close,
                    bracket_close_to_open=bracket_close_to_open,
                    paren_open_to_close=paren_match_local,
                )
                if parsed is None:
                    continue
                decl_abs = body_start_inner + im.start()
                blk = _lookup_nested_span(decl_abs, block_pos, block_spans) or default_blk
                active_end = blk[1] + 1
                encl_paren = _lookup_nested_span(decl_abs, paren_pos, paren_spans)
                if encl_paren is not None:
                    p_open, _p_close = encl_paren
                    ctrl_w = _read_ctrl_keyword_before_paren(ft, p_open)
                    if ctrl_w not in ("if", "while", "switch", "for", "catch"):
                        continue
                    ctrl_end = _find_ctrl_stmt_end(
                        ft,
                        p_open,
                        body_end_inner,
                        ctrl_w,
                        paren_match_local,
                        brace_match_local,
                        ctrl_end_cache,
                        bracket_open_to_close,
                    )
                    active_end = min(active_end, ctrl_end)
                # Advance local namespace aliases, `using namespace`, type aliases, and `using-declaration`s in exact
                # lexical order up to `decl_abs` so every local binding resolves at its OWN declaration offset!
                while True:
                    na_o = local_aliases[da_cur][0] if da_cur < len(local_aliases) else decl_abs
                    nu_o = local_using_ns[du_cur][0] if du_cur < len(local_using_ns) else decl_abs
                    nt_o = local_type_aliases[dta_cur][0] if dta_cur < len(local_type_aliases) else decl_abs
                    nud_o = local_using_decls[dud_cur][0] if dud_cur < len(local_using_decls) else decl_abs
                    min_o = min(na_o, nu_o, nt_o, nud_o)
                    if min_o >= decl_abs:
                        break
                    while du_active and du_active[-1][0] <= min_o:
                        _pe_d, pop_d_ns = du_active.pop()
                        rem_d = du_active_counts.get(pop_d_ns, 0) - 1
                        if rem_d <= 0:
                            du_active_counts.pop(pop_d_ns, None)
                        else:
                            du_active_counts[pop_d_ns] = rem_d
                    if na_o == min_o:
                        a_off_i, a_end_i, a_name_i, a_glob_i, a_segs_i = local_aliases[da_cur]
                        canon_l = _resolve_ns_alias_target(
                            path,
                            a_segs_i,
                            a_glob_i,
                            a_off_i,
                            b_start,
                            enclosing_path,
                            allow_local_first=True,
                            local_ns_lookup=da_by_name,
                            local_using_targets=du_active_counts,
                        )
                        if canon_l is not None:
                            lst_n = da_by_name.setdefault(a_name_i, [])
                            while lst_n and lst_n[-1][0] <= a_off_i:
                                lst_n.pop()
                            lst_n.append((min(a_end_i, lst_n[-1][0]) if lst_n else a_end_i, canon_l))
                        da_cur += 1
                    elif nu_o == min_o:
                        u_off_i, u_end_i, u_glob_i, u_segs_i = local_using_ns[du_cur]
                        canon_du = _resolve_ns_alias_target(
                            path,
                            u_segs_i,
                            u_glob_i,
                            u_off_i,
                            b_start,
                            enclosing_path,
                            allow_local_first=True,
                            local_ns_lookup=da_by_name,
                            local_using_targets=du_active_counts,
                        )
                        if canon_du == _DEGRADED_NS_SENTINEL:
                            eff_e_d = min(u_end_i, du_active[-1][0]) if du_active else u_end_i
                            du_active.append((eff_e_d, "<degraded>"))
                            du_active_counts["<degraded>"] = du_active_counts.get("<degraded>", 0) + 1
                        elif canon_du is not None:
                            du_str = "::".join(canon_du)
                            if du_str:
                                eff_e_d = min(u_end_i, du_active[-1][0]) if du_active else u_end_i
                                du_active.append((eff_e_d, du_str))
                                du_active_counts[du_str] = du_active_counts.get(du_str, 0) + 1
                        du_cur += 1
                    elif nt_o == min_o:
                        t_off_i, t_end_i, t_name_i, t_tgt_i, t_glob_i = local_type_aliases[dta_cur]
                        r_t, r_g, r_sc = _resolve_type_expr_once(
                            path, t_tgt_i, t_glob_i, t_off_i, b_start, enclosing_path, da_by_name, dta_by_name, du_active_counts
                        )
                        lst_t = dta_by_name.setdefault(t_name_i, [])
                        while lst_t and lst_t[-1][0] <= t_off_i:
                            lst_t.pop()
                        lst_t.append((min(t_end_i, lst_t[-1][0]) if lst_t else t_end_i, r_t, r_g, r_sc))
                        dta_cur += 1
                    else:
                        ud_off_i, ud_end_i, ud_glob_i, ud_segs_i, ud_name_i = local_using_decls[dud_cur]
                        if ud_name_i in declared_type_short_names:
                            t_ns_i = _resolve_ns_alias_target(
                                path,
                                ud_segs_i,
                                ud_glob_i,
                                ud_off_i,
                                b_start,
                                enclosing_path,
                                allow_local_first=True,
                                local_ns_lookup=da_by_name,
                                local_using_targets=du_active_counts,
                            )
                            if t_ns_i == _DEGRADED_NS_SENTINEL:
                                if _DEGRADED_STOP_QUAL in stop_depth:
                                    lst_t = dta_by_name.setdefault(ud_name_i, [])
                                    while lst_t and lst_t[-1][0] <= ud_off_i:
                                        lst_t.pop()
                                    lst_t.append((min(ud_end_i, lst_t[-1][0]) if lst_t else ud_end_i, _DEGRADED_STOP_QUAL, True, ()))
                            elif t_ns_i is not None:
                                res_lt = _lookup_qualified_type_in_ns(path, t_ns_i, ud_name_i, b_start)
                                if res_lt is not None:
                                    lst_t = dta_by_name.setdefault(ud_name_i, [])
                                    while lst_t and lst_t[-1][0] <= ud_off_i:
                                        lst_t.pop()
                                    lst_t.append((min(ud_end_i, lst_t[-1][0]) if lst_t else ud_end_i, res_lt[0], res_lt[1], res_lt[2]))
                        dud_cur += 1
                while du_active and du_active[-1][0] <= decl_abs:
                    _pe_d, pop_d_ns = du_active.pop()
                    rem_d = du_active_counts.get(pop_d_ns, 0) - 1
                    if rem_d <= 0:
                        du_active_counts.pop(pop_d_ns, None)
                    else:
                        du_active_counts[pop_d_ns] = rem_d
                resolved_decl = _resolve_type_expr_once(
                    path, parsed[0], parsed[1], decl_abs, b_start, enclosing_path, da_by_name, dta_by_name, du_active_counts
                )
                local_decls_by_var.setdefault(w, []).append((decl_abs, active_end, resolved_decl))
            for d_lst_v in local_decls_by_var.values():
                if len(d_lst_v) > 1:
                    d_lst_v.sort(key=lambda item: item[0])

            close_p = _find_func_param_close_paren(ft, b_start - 1)
            if close_p >= 0:
                open_p = _skip_balanced_backward(ft, close_p, "(", ")")
                if open_p >= 0:
                    param_slice = ft[open_p + 1 : close_p]
                    for im in _IDENT_AT_RE.finditer(param_slice):
                        w = im.group(0)
                        if w not in needed_recvs:
                            continue
                        parsed = _scan_receiver_decl_before(param_slice, im.start(), im.end(), allow_param_boundary=True)
                        if parsed is not None:
                            param_decls[w] = _resolve_type_expr_once(
                                path, parsed[0], parsed[1], b_start, b_start, enclosing_path
                            )

            for w in needed_recvs:
                for k_sc in range(len(enclosing_path), -1, -1):
                    hit_out = _lookup_outer_decl_in_scope(
                        path, w, enclosing_path[:k_sc], b_start, is_qualified_lookup=False
                    )
                    if hit_out is not None:
                        outer_decls_for_fn[w] = hit_out
                        break

        # LIFO sweep cursors (strictly O(1) amortized per declaration/directive/call site)
        decl_cursor: dict[str, int] = {w: 0 for w in local_decls_by_var}
        decl_active: dict[str, list[tuple[int, tuple[str, bool, tuple[str, ...]]]]] = {w: [] for w in local_decls_by_var}

        u_cur = 0
        u_active: list[tuple[int, str]] = []
        u_active_counts: dict[str, int] = {}
        u_deg_active: list[int] = []
        outer_deg_using = _has_outer_degraded_using(path, b_start, enclosing_path)
        a_cur = 0
        ta_cur = 0
        ud_cur = 0
        call_ns_by_name: dict[str, list[tuple[int, tuple[str, ...]]]] = {}
        call_ta_by_name: dict[str, list[tuple[int, str, bool, tuple[str, ...]]]] = {}
        call_using_fn_by_name: dict[str, list[tuple[int, str]]] = {}
        # Cache outer qualified receiver & static unqualified call lookups (O(1) on 7,300+ repeated calls!)
        static_qual_recv_cache: dict[tuple[str, bool, tuple[str, ...]], tuple[str, bool, tuple[str, ...]] | None] = {}
        static_unqual_call_cache: dict[str, str | None] = {}
        outer_unqual_match_cache: dict[str, list[str]] = {}
        has_local_ns_aliases = bool(local_aliases)
        has_local_using_ns = bool(local_using_ns)
        has_local_using_decls = bool(local_using_decls)

        calls: list[tuple[str, str, int, int, int]] = []
        for callee, abs_off, ln, col, is_member, recv_word, is_qualified, is_global_rooted, q_segs in raw_calls:
            # Advance local aliases, `using namespace`, type aliases, and `using-declaration`s in offset order up to `abs_off`!
            while True:
                next_a = local_aliases[a_cur][0] if a_cur < len(local_aliases) else abs_off
                next_u = local_using_ns[u_cur][0] if u_cur < len(local_using_ns) else abs_off
                next_ta = local_type_aliases[ta_cur][0] if (has_qual_non_member and ta_cur < len(local_type_aliases)) else abs_off
                next_ud = local_using_decls[ud_cur][0] if ud_cur < len(local_using_decls) else abs_off
                min_c = min(next_a, next_u, next_ta, next_ud)
                if min_c >= abs_off:
                    break
                while u_active and u_active[-1][0] <= min_c:
                    _pe, pop_ns = u_active.pop()
                    rem = u_active_counts.get(pop_ns, 0) - 1
                    if rem <= 0:
                        u_active_counts.pop(pop_ns, None)
                    else:
                        u_active_counts[pop_ns] = rem
                while u_deg_active and u_deg_active[-1] <= min_c:
                    u_deg_active.pop()
                if next_a == min_c:
                    a_off_i, a_end_i, a_name_i, a_glob_i, a_segs_i = local_aliases[a_cur]
                    canon_c = _resolve_ns_alias_target(
                        path,
                        a_segs_i,
                        a_glob_i,
                        a_off_i,
                        b_start,
                        enclosing_path,
                        allow_local_first=True,
                        local_ns_lookup=call_ns_by_name,
                        local_using_targets=u_active_counts,
                    )
                    if canon_c is not None:
                        lst_cn = call_ns_by_name.setdefault(a_name_i, [])
                        while lst_cn and lst_cn[-1][0] <= a_off_i:
                            lst_cn.pop()
                        lst_cn.append((min(a_end_i, lst_cn[-1][0]) if lst_cn else a_end_i, canon_c))
                    a_cur += 1
                elif next_u == min_c:
                    u_off_i, u_end_i, u_glob_i, u_segs_i = local_using_ns[u_cur]
                    canon_lu = _resolve_ns_alias_target(
                        path,
                        u_segs_i,
                        u_glob_i,
                        u_off_i,
                        b_start,
                        enclosing_path,
                        allow_local_first=True,
                        local_ns_lookup=call_ns_by_name,
                        local_using_targets=u_active_counts,
                    )
                    if canon_lu == _DEGRADED_NS_SENTINEL:
                        eff_d = min(u_end_i, u_deg_active[-1]) if u_deg_active else u_end_i
                        u_deg_active.append(eff_d)
                        eff_end = min(u_end_i, u_active[-1][0]) if u_active else u_end_i
                        u_active.append((eff_end, "<degraded>"))
                        u_active_counts["<degraded>"] = u_active_counts.get("<degraded>", 0) + 1
                    elif canon_lu is not None:
                        canon_lu_str = "::".join(canon_lu)
                        if canon_lu_str:
                            eff_end = min(u_end_i, u_active[-1][0]) if u_active else u_end_i
                            u_active.append((eff_end, canon_lu_str))
                            u_active_counts[canon_lu_str] = u_active_counts.get(canon_lu_str, 0) + 1
                            if "<degraded>" in rev_ns_using and _scope_reaches_ns_before(
                                path, canon_lu, "<degraded>", b_start
                            ):
                                eff_d = min(u_end_i, u_deg_active[-1]) if u_deg_active else u_end_i
                                u_deg_active.append(eff_d)
                    u_cur += 1
                elif next_ta == min_c:
                    t_off_i, t_end_i, t_name_i, t_tgt_i, t_glob_i = local_type_aliases[ta_cur]
                    r_t, r_g, r_sc = _resolve_type_expr_once(
                        path, t_tgt_i, t_glob_i, t_off_i, b_start, enclosing_path, call_ns_by_name, call_ta_by_name, u_active_counts
                    )
                    lst_ct = call_ta_by_name.setdefault(t_name_i, [])
                    while lst_ct and lst_ct[-1][0] <= t_off_i:
                        lst_ct.pop()
                    lst_ct.append((min(t_end_i, lst_ct[-1][0]) if lst_ct else t_end_i, r_t, r_g, r_sc))
                    ta_cur += 1
                else:
                    ud_off_i, ud_end_i, ud_glob_i, ud_segs_i, ud_name_i = local_using_decls[ud_cur]
                    need_fn_ud = ud_name_i in short_to_quals or ud_segs_i == _DEGRADED_NS_SENTINEL
                    need_ty_ud = has_qual_non_member and (ud_name_i in declared_type_short_names or ud_segs_i == _DEGRADED_NS_SENTINEL)
                    if need_fn_ud or need_ty_ud:
                        t_ns_c = _resolve_ns_alias_target(
                            path,
                            ud_segs_i,
                            ud_glob_i,
                            ud_off_i,
                            b_start,
                            enclosing_path,
                            allow_local_first=True,
                            local_ns_lookup=call_ns_by_name,
                            local_using_targets=u_active_counts,
                        )
                        if need_fn_ud:
                            fn_hit_c: str | None = None
                            if t_ns_c == _DEGRADED_NS_SENTINEL:
                                fn_hit_c = _DEGRADED_STOP_QUAL if _DEGRADED_STOP_QUAL in stop_depth else None
                            elif t_ns_c is not None:
                                fn_hit_c = _lookup_qualified_callee_in_ns(path, t_ns_c, ud_name_i, b_start)
                            if fn_hit_c is not None:
                                lst_cf = call_using_fn_by_name.setdefault(ud_name_i, [])
                                while lst_cf and lst_cf[-1][0] <= ud_off_i:
                                    lst_cf.pop()
                                lst_cf.append((min(ud_end_i, lst_cf[-1][0]) if lst_cf else ud_end_i, fn_hit_c))
                        if need_ty_ud:
                            if t_ns_c == _DEGRADED_NS_SENTINEL:
                                if _DEGRADED_STOP_QUAL in stop_depth:
                                    lst_ct = call_ta_by_name.setdefault(ud_name_i, [])
                                    while lst_ct and lst_ct[-1][0] <= ud_off_i:
                                        lst_ct.pop()
                                    lst_ct.append((min(ud_end_i, lst_ct[-1][0]) if lst_ct else ud_end_i, _DEGRADED_STOP_QUAL, True, ()))
                            elif t_ns_c is not None:
                                res_ct = _lookup_qualified_type_in_ns(path, t_ns_c, ud_name_i, b_start)
                                if res_ct is not None:
                                    lst_ct = call_ta_by_name.setdefault(ud_name_i, [])
                                    while lst_ct and lst_ct[-1][0] <= ud_off_i:
                                        lst_ct.pop()
                                    lst_ct.append((min(ud_end_i, lst_ct[-1][0]) if lst_ct else ud_end_i, res_ct[0], res_ct[1], res_ct[2]))
                    ud_cur += 1

            while u_active and u_active[-1][0] <= abs_off:
                _pe, pop_ns = u_active.pop()
                rem = u_active_counts.get(pop_ns, 0) - 1
                if rem <= 0:
                    u_active_counts.pop(pop_ns, None)
                else:
                    u_active_counts[pop_ns] = rem
            while u_deg_active and u_deg_active[-1] <= abs_off:
                u_deg_active.pop()

            if is_member:
                if not recv_word:
                    continue
                if recv_word == "this" and not is_qualified:
                    resolved_recv: tuple[str, bool, tuple[str, ...]] | None = (
                        ("::".join(enclosing_path), True, ()) if enclosing_path else None
                    )
                elif is_qualified:
                    if len(q_segs) > _MAX_CONTAINER_DEPTH:
                        if _DEGRADED_STOP_QUAL in stop_depth:
                            calls.append((_DEGRADED_STOP_QUAL, callee, abs_off, ln, col))
                        continue
                    # Qualified or global-rooted receiver (`::r[0].stop()`, `::Alias::r[0].stop()`, `Device::Alias::r[0].stop()`):
                    # resolve namespace alias chain segment-by-segment + O(log D) per-(name, scope) lookup!
                    q_cache_key = (recv_word, is_global_rooted, q_segs)
                    can_cache_q_recv = is_global_rooted or (not has_local_ns_aliases and not has_local_using_ns)
                    if can_cache_q_recv and q_cache_key in static_qual_recv_cache:
                        resolved_recv = static_qual_recv_cache[q_cache_key]
                    else:
                        resolved_recv = None
                        saw_deg_recv = False
                        if is_global_rooted:
                            target_sc = _expand_ns_chain_from_base(
                                path, (), q_segs, abs_off, b_start, allow_local_first=False, first_seg_is_qualified=True
                            )
                            if target_sc == _DEGRADED_NS_SENTINEL:
                                saw_deg_recv = True
                            elif target_sc is not None:
                                resolved_recv = _lookup_outer_decl_in_scope(path, recv_word, target_sc, b_start)
                                if resolved_recv is None and (
                                    using_budget_exceeded[0]
                                    or ("<degraded>" in rev_ns_using and _scope_reaches_ns_before(path, target_sc, "<degraded>", b_start))
                                ):
                                    saw_deg_recv = True
                        else:
                            for k_sc in range(len(enclosing_path), -1, -1):
                                target_sc = _expand_ns_chain_from_base(
                                    path,
                                    enclosing_path[:k_sc],
                                    q_segs,
                                    abs_off,
                                    b_start,
                                    allow_local_first=(k_sc == len(enclosing_path)),
                                    local_ns_lookup=call_ns_by_name,
                                    local_using_targets=u_active_counts if k_sc == len(enclosing_path) else None,
                                )
                                if target_sc == _DEGRADED_NS_SENTINEL:
                                    saw_deg_recv = True
                                    continue
                                if target_sc is None:
                                    continue
                                resolved_recv = _lookup_outer_decl_in_scope(path, recv_word, target_sc, b_start)
                                if resolved_recv is not None:
                                    break
                                if using_budget_exceeded[0] or (
                                    "<degraded>" in rev_ns_using
                                    and _scope_reaches_ns_before(path, target_sc, "<degraded>", b_start)
                                ):
                                    saw_deg_recv = True
                        if resolved_recv is None and saw_deg_recv:
                            resolved_recv = (_DEGRADED_STOP_QUAL, True, ())
                        if can_cache_q_recv:
                            static_qual_recv_cache[q_cache_key] = resolved_recv
                else:
                    resolved_recv = None
                    if recv_word in local_decls_by_var:
                        d_list = local_decls_by_var[recv_word]
                        d_cur = decl_cursor[recv_word]
                        d_stk = decl_active[recv_word]
                        while d_cur < len(d_list) and d_list[d_cur][0] < abs_off:
                            d_off_i, d_end_i, d_parsed_i = d_list[d_cur]
                            while d_stk and d_stk[-1][0] <= d_off_i:
                                d_stk.pop()
                            eff_end = min(d_end_i, d_stk[-1][0]) if d_stk else d_end_i
                            d_stk.append((eff_end, d_parsed_i))
                            d_cur += 1
                        decl_cursor[recv_word] = d_cur
                        while d_stk and d_stk[-1][0] <= abs_off:
                            d_stk.pop()
                        if d_stk:
                            resolved_recv = d_stk[-1][1]
                    if resolved_recv is None:
                        resolved_recv = param_decls.get(recv_word)
                    if resolved_recv is None:
                        resolved_recv = outer_decls_for_fn.get(recv_word)
                    if (
                        resolved_recv is None
                        and using_budget_exceeded[0]
                        and _DEGRADED_STOP_QUAL in stop_depth
                        and (rev_ns_using or u_active_counts)
                    ):
                        resolved_recv = (_DEGRADED_STOP_QUAL, True, ())
                if resolved_recv is None:
                    continue
                if resolved_recv[0] == _DEGRADED_STOP_QUAL:
                    target_qual = _DEGRADED_STOP_QUAL if _DEGRADED_STOP_QUAL in stop_depth else None
                else:
                    target_qual = _lookup_member_target(resolved_recv[0], resolved_recv[1], resolved_recv[2], callee)
            else:
                deg_using_now = outer_deg_using or bool(u_deg_active)
                owner_tag_now = local_method_owner_tag.get((path, def_id))
                lam_binds_fn = local_lambda_vars_by_fn.get((path, def_id))
                lam_names_fn = local_lambda_var_names_by_fn.get((path, def_id))
                lam_matched = False
                lam_hit: str | None = None
                if not is_qualified and lam_binds_fn and lam_names_fn and callee in lam_names_fn:
                    for lb_off, lb_end, lb_name, lb_qual in lam_binds_fn:
                        if lb_name == callee and lb_off < abs_off < lb_end:
                            lam_matched = True
                            lam_hit = lb_qual or None
                if lam_matched:
                    target_qual = lam_hit
                elif not is_qualified and owner_tag_now is not None and f"{owner_tag_now[1]}::{callee}" in defs_by_qual:
                    target_qual = f"{owner_tag_now[1]}::{callee}"
                elif (
                    not is_qualified
                    and not has_local_using_ns
                    and not has_local_using_decls
                    and not (lam_names_fn and callee in lam_names_fn)
                    and callee in static_unqual_call_cache
                ):
                    target_qual = static_unqual_call_cache[callee]
                else:
                    target_qual = _resolve_non_member_target(
                        path_k=path,
                        callee=callee,
                        is_qualified=is_qualified,
                        is_global_rooted=is_global_rooted,
                        q_segs=q_segs,
                        at_off=abs_off,
                        b_start=b_start,
                        enclosing_path=enclosing_path,
                        local_using_counts=u_active_counts,
                        local_ns_lookup=call_ns_by_name,
                        local_ta_lookup=call_ta_by_name,
                        local_using_fn_lookup=call_using_fn_by_name,
                        outer_match_cache=outer_unqual_match_cache,
                        degraded_using_active=deg_using_now,
                    )
                    if (
                        not is_qualified
                        and not has_local_using_ns
                        and not has_local_using_decls
                        and not (lam_names_fn and callee in lam_names_fn)
                    ):
                        static_unqual_call_cache[callee] = target_qual
            if target_qual is not None:
                calls.append((target_qual, callee, abs_off, ln, col))
        if iife_calls_fn:
            calls.extend(iife_calls_fn)
        span_calls[(path, def_id)] = calls

    # Step 1–4: Symmetric bounded 8-hop propagation of guaranteed Wi-Fi stops, starts, reachable `possible_stop`
    # helpers (with same-block restart cancellation!), and effective cancel sets
    (
        stop_depth,
        uncond_start_depth,
        reachable_may_stop_depth,
        effective_starts_by_fn,
        effective_stops_by_fn,
    ) = _propagate_wifi_state_summaries(
        defs_by_qual=defs_by_qual,
        span_info_by_key=span_info_by_key,
        span_calls=span_calls,
        direct_all_stops_by_fn=direct_all_stops_by_fn,
        direct_uncond_stops_by_fn=direct_uncond_stops_by_fn,
        direct_all_starts_by_fn=direct_all_starts_by_fn,
        direct_uncond_starts_by_fn=direct_uncond_starts_by_fn,
        has_degraded_wifi_stop=has_degraded_wifi_stop,
        allow_degraded_stop=(_DEGRADED_STOP_QUAL in stop_depth),
        ensure_calls_classified=_ensure_calls_classified,
        ensure_dead_classified=_ensure_dead_classified,
        get_uncond_convergent_merges=_get_uncond_convergent_merges,
        get_all_convergent_chains=_get_all_convergent_chains,
        get_fn_block_idx=_get_fn_block_idx,
        cond_cache=cond_cache,
        dead_cache=dead_cache,
    )

    # Step 5: Single final emission pass — emit verified helper/lambda stop calls (depths 0..7 -> 1..8 edges), reachable
    # `possible_stop` helper/lambda/direct calls (never from dead `if (false)` and never when cancelled by an
    # unconditional restart inside the same block!), verified unconditional helper start calls, AND convergent merges!
    def _clean_disp_qual(q_raw: str) -> str:
        if q_raw.startswith("<lambda:"):
            return "<lambda>"
        if q_raw.startswith("<local_tag:") and ">::" in q_raw:
            return q_raw.split(">::", 1)[1]
        if "<anon_tag:" in q_raw and ">::" in q_raw:
            return q_raw.split(">::", 1)[1]
        return q_raw

    existing_stop_keys = {(str(s["file"]), int(s.get("offset", 0)), str(s.get("token", ""))) for s in wifi_stops}
    existing_start_keys = {(str(w["file"]), int(w.get("offset", 0)), str(w.get("token", ""))) for w in wifi_starts}
    extra_starts_by_fn: dict[tuple[str, int], set[int]] = {}
    extra_stops_by_fn: dict[tuple[str, int], set[int]] = {}
    for meta, fn_b_start, _b_end, kind, def_id, _qual_name, _encl in span_records:
        path = meta["path"]
        fk = (path, def_id)
        if fk in local_method_owner_tag or fk in local_lambda_owner_fn:
            continue
        ft_fn = meta["full_text"]
        phys_map = meta["phys_map"]
        fn_calls = span_calls.get(fk, ())
        blk_info_fn = _get_fn_block_idx(fk)
        hit_start_calls = (
            [
                (target_qual, abs_off, ln, col)
                for target_qual, _callee, abs_off, ln, col in fn_calls
                if target_qual in uncond_start_depth
            ]
            if uncond_start_depth
            else []
        )
        final_all_starts = set(direct_all_starts_by_fn.get(fk, ()))
        if hit_start_calls:
            st_call_offs_s = {abs_off for _, abs_off, _, _ in hit_start_calls}
            final_all_starts.update(st_call_offs_s)
            extra_starts_by_fn[fk] = st_call_offs_s
        hit_stop_calls = [
            (target_qual, abs_off, ln, col)
            for target_qual, _callee, abs_off, ln, col in fn_calls
            if target_qual in stop_depth
        ]
        hit_maybe_stop_calls = (
            [
                (target_qual, abs_off, ln, col)
                for target_qual, _callee, abs_off, ln, col in fn_calls
                if target_qual in reachable_may_stop_depth
            ]
            if reachable_may_stop_depth
            else []
        )
        all_cancel_stops_fn = set(direct_all_stops_by_fn.get(fk, ()))
        if hit_stop_calls or hit_maybe_stop_calls:
            sp_call_offs = {abs_off for _, abs_off, _, _ in hit_stop_calls} | {
                abs_off for _, abs_off, _, _ in hit_maybe_stop_calls
            }
            all_cancel_stops_fn.update(sp_call_offs)
            extra_stops_by_fn[fk] = sp_call_offs
        conv_start_chains_fn = (
            _get_all_convergent_chains(fk, final_all_starts, sorted(all_cancel_stops_fn)) if final_all_starts else []
        )
        if hit_stop_calls:
            stop_call_offs = [abs_off for _, abs_off, _, _ in hit_stop_calls]
            _ensure_calls_classified(path, def_id, stop_call_offs)
            _ensure_dead_classified(path, def_id, stop_call_offs)
            for target_qual, abs_off, ln, col in hit_stop_calls:
                tok_s = f"{_clean_disp_qual(target_qual)}()"
                sk = (path, abs_off, tok_s)
                if sk in existing_stop_keys:
                    continue
                existing_stop_keys.add(sk)
                phys_ln = phys_map[abs_off] if (phys_map is not None and 0 <= abs_off < len(phys_map)) else ln
                is_dead_call = dead_cache.get((path, def_id, abs_off), False)
                in_cond = True if is_dead_call else cond_cache[(path, def_id, abs_off)]
                ev_s: dict[str, Any] = {
                    "token": tok_s,
                    "file": path,
                    "line": phys_ln,
                    "col": col,
                    "offset": abs_off,
                    "scope": kind,
                    "scope_id": def_id,
                    "conditional": in_cond,
                }
                if (
                    in_cond
                    and not is_dead_call
                    and not _is_stop_cancelled_in_same_block(
                        ft_fn,
                        fn_b_start,
                        abs_off,
                        final_all_starts,
                        blk_info_fn,
                        precomputed_spans=meta.get("func_spans"),
                        env_cache=meta.get("initial_env_cache"),
                        convergent_start_merges=conv_start_chains_fn,
                    )
                ):
                    ev_s["possible_stop"] = True
                wifi_stops.append(ev_s)
        if hit_maybe_stop_calls:
            ms_offs = [abs_off for _, abs_off, _, _ in hit_maybe_stop_calls]
            _ensure_dead_classified(path, def_id, ms_offs)
            for target_qual, abs_off, ln, col in hit_maybe_stop_calls:
                if dead_cache[(path, def_id, abs_off)]:
                    continue
                if _is_stop_cancelled_in_same_block(
                    ft_fn,
                    fn_b_start,
                    abs_off,
                    final_all_starts,
                    blk_info_fn,
                    precomputed_spans=meta.get("func_spans"),
                    env_cache=meta.get("initial_env_cache"),
                    convergent_start_merges=conv_start_chains_fn,
                ):
                    continue
                tok_ms = f"{_clean_disp_qual(target_qual)}()"
                sk_ms = (path, abs_off, tok_ms)
                if sk_ms in existing_stop_keys:
                    continue
                existing_stop_keys.add(sk_ms)
                phys_ln = phys_map[abs_off] if (phys_map is not None and 0 <= abs_off < len(phys_map)) else ln
                wifi_stops.append(
                    {
                        "token": tok_ms,
                        "file": path,
                        "line": phys_ln,
                        "col": col,
                        "offset": abs_off,
                        "scope": kind,
                        "scope_id": def_id,
                        "conditional": True,
                        "possible_stop": True,
                    }
                )
        if hit_start_calls:
            _ensure_calls_classified(path, def_id, [abs_off for _, abs_off, _, _ in hit_start_calls])
            for target_qual, abs_off, ln, col in hit_start_calls:
                tok_w = f"{_clean_disp_qual(target_qual)}()"
                wk = (path, abs_off, tok_w)
                if wk in existing_start_keys:
                    continue
                existing_start_keys.add(wk)
                phys_ln = phys_map[abs_off] if (phys_map is not None and 0 <= abs_off < len(phys_map)) else ln
                in_cond = cond_cache[(path, def_id, abs_off)]
                wifi_starts.append(
                    {
                        "token": tok_w,
                        "file": path,
                        "line": phys_ln,
                        "col": col,
                        "offset": abs_off,
                        "scope": kind,
                        "scope_id": def_id,
                        "conditional": in_cond,
                    }
                )
        final_st_merges_set: set[int] = set()
        if final_all_starts:
            final_st_merges = _get_uncond_convergent_merges(fk, final_all_starts, effective_stops_by_fn.get(fk, ()))
            final_st_merges_set = set(final_st_merges)
            _emit_convergent_merges_for_fn(fk, final_st_merges, is_start=True)
        final_all_stops = set(direct_all_stops_by_fn.get(fk, ()))
        final_all_stops.update(abs_off for _, abs_off, _, _ in hit_stop_calls)
        if final_all_stops:
            final_merges = _get_uncond_convergent_merges(fk, final_all_stops, effective_starts_by_fn.get(fk, ()))
            _emit_convergent_merges_for_fn(fk, final_merges, is_start=False)
            # If EVERY branch of an exhaustive `if/else` stopped Wi-Fi (killing any pre-`if` start) and NOT every
            # branch restarted Wi-Fi (`m not in final_st_merges_set`), overlap after the merge is conditional -> WARN!
            any_stop_merges = _get_uncond_convergent_merges(fk, final_all_stops, ())
            possible_stop_merges = [
                m for m in any_stop_merges if m not in set(final_merges) and m not in final_st_merges_set
            ]
            _emit_convergent_merges_for_fn(fk, possible_stop_merges, is_start=False, possible_stop=True)
    _mark_direct_possible_stops(extra_starts_by_fn, extra_stops_by_fn)


def _resolve_hex(token: str, defines: dict[str, tuple[str, str, int]]) -> tuple[str | None, str | None, int | None]:
    tok = token.strip().strip("() ")
    parsed = parse_7bit_i2c_addr(tok)
    if parsed:
        return parsed, None, None
    if tok in defines:
        raw, path, line = defines[tok]
        m = _HEX_RE.search(raw)
        if m:
            p2 = parse_7bit_i2c_addr(m.group(0))
            if p2:
                return p2, path, line
    return None, None, None


def analyze_firmware(
    firmware_files: list[FirmwareFileInput],
    symptom: str = "",
    board_type: str = "",
) -> dict[str, Any]:
    """Extract deterministic parameters, line numbers, unit-sanity warnings, beginner signals, and domain hint."""
    defines: dict[str, tuple[str, str, int]] = {}
    all_lines: list[tuple[str, int, str]] = []
    active_files_lines: list[tuple[str, list[str], list[int]]] = []

    raw_text_parts: list[str] = [symptom]
    target_text_parts: list[str] = [symptom, board_type]
    for f in firmware_files:
        raw_text_parts.append(f.content)
        target_text_parts.append(f.content)
        # Strip comments & #if 0 for #define collection (keeping string/hex values in defines),
        # and strip string/char literals with exact per-character physical line mapping (skip duplicate pass when no `#define`).
        raw_ns, ns_map = _strip_comments_and_strings_with_line_map(f.content, strip_strings=True)
        no_strings, ns_phys = _strip_if0_blocks_with_line_map(raw_ns, ns_map)
        active_lines = no_strings.splitlines()
        active_files_lines.append((f.path, active_lines, ns_phys))
        if "define" in no_strings:
            raw_nc, nc_map = _strip_comments_and_strings_with_line_map(f.content, strip_strings=False)
            no_comments, nc_phys = _strip_if0_blocks_with_line_map(raw_nc, nc_map)
            nc_lines = no_comments.splitlines()
            nc_offsets = _build_line_offsets(nc_lines)
            for idx, line in enumerate(nc_lines, start=1):
                dm = _DEFINE_RE.match(line)
                if dm:
                    name = dm.group(1)
                    val = dm.group(2).strip().rstrip(";").strip()
                    off = nc_offsets[idx - 1]
                    phys_ln = nc_phys[off] if 0 <= off < len(nc_phys) else idx
                    defines[name] = (val, f.path, phys_ln)
        ns_offsets = _build_line_offsets(active_lines)
        for idx, line in enumerate(active_lines, start=1):
            off = ns_offsets[idx - 1]
            phys_ln = ns_phys[off] if 0 <= off < len(ns_phys) else idx
            all_lines.append((f.path, phys_ln, line))

    strapping_pin_usages: list[dict[str, Any]] = []
    wifi_active_starts: list[dict[str, Any]] = []
    wifi_stops: list[dict[str, Any]] = []
    adc2_reads: list[dict[str, Any]] = []
    uart_bauds: list[dict[str, Any]] = []
    scan_metas: list[dict[str, Any]] = []
    for path, active_lines, phys_map in active_files_lines:
        sig = _scan_beginner_firmware_signals(path, active_lines, defines, char_phys_lines=phys_map)
        strapping_pin_usages.extend(sig["strapping_pin_usages"])
        wifi_active_starts.extend(sig["wifi_active_starts"])
        wifi_stops.extend(sig["wifi_stops"])
        adc2_reads.extend(sig["adc2_reads"])
        uart_bauds.extend(sig["uart_bauds"])
        scan_metas.append(sig["_scan_meta"])
    _propagate_helper_wifi_stops(scan_metas, wifi_active_starts, wifi_stops)

    target_mcu_family = _detect_mcu_family_from_text("\n".join(target_text_parts))
    combined_low = "\n".join(raw_text_parts).lower()
    warnings: list[str] = []
    extracted_params: list[ExtractedCodeParam] = []

    # 1. I2C extraction
    i2c_addr: str | None = None
    i2c_addr_file: str | None = None
    i2c_addr_line: int | None = None
    i2c_clock_hz: int | None = None
    i2c_clock_file: str | None = None
    i2c_clock_line: int | None = None
    sda_gpio: int | None = None
    scl_gpio: int | None = None

    for name, (val, path, line) in defines.items():
        low_name = name.lower()
        if any(k in low_name for k in ("bme280_addr", "bmp280_addr", "aht20_addr", "i2c_addr", "sensor_addr", "dev_addr")):
            hm = _HEX_RE.search(val)
            if hm:
                parsed_addr = parse_7bit_i2c_addr(hm.group(0))
                if parsed_addr:
                    i2c_addr, i2c_addr_file, i2c_addr_line = parsed_addr, path, line
        if any(k in low_name for k in ("i2c_clock", "i2c_freq", "wire_clock")):
            cleaned = val.strip("() ").replace("_", "").replace("UL", "").replace("ul", "").strip()
            if _INT_RE.fullmatch(cleaned):
                parsed_clk = _safe_parse_int(cleaned, 10)
                if parsed_clk is not None:
                    i2c_clock_hz, i2c_clock_file, i2c_clock_line = parsed_clk, path, line
        if low_name in ("i2c_sda_pin", "sda_pin", "pin_sda"):
            sda_gpio = _resolve_int(val, defines)
        if low_name in ("i2c_scl_pin", "scl_pin", "pin_scl"):
            scl_gpio = _resolve_int(val, defines)

    for path, line_no, line in all_lines:
        bm = _WIRE_BEGIN_RE.search(line)
        if bm:
            sda_gpio = sda_gpio if sda_gpio is not None else _resolve_int(bm.group(1), defines)
            scl_gpio = scl_gpio if scl_gpio is not None else _resolve_int(bm.group(2), defines)
        cm = _WIRE_CLOCK_RE.search(line)
        if cm and i2c_clock_hz is None:
            resolved = _resolve_int(cm.group(1), defines)
            if resolved is not None:
                i2c_clock_hz, i2c_clock_file, i2c_clock_line = resolved, path, line_no
        tm = _WIRE_TX_RE.search(line)
        if tm and i2c_addr is None:
            hex_val, def_file, def_line = _resolve_hex(tm.group(1), defines)
            if hex_val:
                i2c_addr = hex_val
                i2c_addr_file = def_file or path
                i2c_addr_line = def_line or line_no

    # Unit sanity check (ROLE_2_AI_WORKFLOW.md: block impossible frequencies like 1000 MHz or 0 Hz)
    clock_unit_invalid = False
    if i2c_clock_hz is not None and (i2c_clock_hz <= 0 or i2c_clock_hz > 3_400_000):
        clock_unit_invalid = True
        warnings.append(
            f"Unit Validation Warning: 偵測到異常 I2C 時鐘設定 ({i2c_clock_hz} Hz = {i2c_clock_hz / 1_000_000:.2f} MHz)，"
            "超出 I2C 合法範圍（> 0 Hz 且 ≤ 3.4 MHz；Standard 100 kHz / Fast 400 kHz），請檢查單位是否誤寫。"
        )
    elif "1000 mhz" in combined_low or "1000mhz" in combined_low:
        clock_unit_invalid = True
        warnings.append(
            "Unit Validation Warning: 偵測到 1000 MHz 異常頻率單位，ESP32 與 I2C 匯流排不可能運行於 1000 MHz，請確認單位是否應為 kHz。"
        )

    # 2. Zone B: ESP32 GPIO Output vs Input-Only Pin Detection
    output_pins: list[dict[str, Any]] = []
    input_only_violations: list[dict[str, Any]] = []
    seen_out_pins: set[int] = set()
    for path, line_no, line in all_lines:
        for pat in (_PINMODE_OUT_RE, _DIGITAL_WRITE_RE):
            m = pat.search(line)
            if not m:
                continue
            pin_num = _resolve_int(m.group(1), defines)
            if pin_num is None or pin_num in seen_out_pins:
                continue
            seen_out_pins.add(pin_num)
            entry = {"gpio": pin_num, "token": m.group(1), "file": path, "line": line_no}
            output_pins.append(entry)
            if pin_num in ESP32_INPUT_ONLY_GPIOS:
                input_only_violations.append(entry)
    for role_name, pin_num in (("I2C_SDA", sda_gpio), ("I2C_SCL", scl_gpio)):
        if pin_num is not None and pin_num in ESP32_INPUT_ONLY_GPIOS and pin_num not in seen_out_pins:
            seen_out_pins.add(pin_num)
            input_only_violations.append(
                {
                    "gpio": pin_num,
                    "token": role_name,
                    "file": firmware_files[0].path if firmware_files else "src/main.cpp",
                    "line": 1,
                }
            )

    # 3. Zone C: CAN Bus (TWAI) extraction
    can_bitrate_kbps: int | None = None
    can_mode: str | None = None
    can_line: int | None = None
    can_file: str | None = None
    for path, line_no, line in all_lines:
        rm = _TWAI_RATE_RE.search(line)
        if rm:
            val = _safe_parse_int(rm.group(1), 10)
            if val is not None:
                can_bitrate_kbps = val * 1000 if rm.group(2).upper() == "MBITS" else val
                can_file, can_line = path, line_no
        mm = _TWAI_MODE_RE.search(line)
        if mm:
            can_mode = f"TWAI_MODE_{mm.group(1)}"
            can_file = can_file or path
            can_line = can_line or line_no

    # 4. Zone D: MOSFET extraction
    mosfet_part: str | None = None
    for candidate_part in ("IRF540N", "AO3400A", "IRL540", "IRLZ44N", "2N7002"):
        if candidate_part.lower() in combined_low:
            mosfet_part = candidate_part
            break

    # 5. Domain classification
    has_i2c = (
        i2c_addr is not None
        or i2c_clock_hz is not None
        or any(k in combined_low for k in ("wire.h", "bme280", "bmp280", "aht20", "i2c", "sda", "scl"))
    )
    has_can = can_bitrate_kbps is not None or any(k in combined_low for k in ("twai", "can_tx", "canh", "sn65hvd230", "can bus"))
    has_mosfet = mosfet_part is not None or any(k in combined_low for k in ("mosfet", "v_gs", "vgs", "rds(on)", "ao3400", "irf540"))

    domain: ProblemDomain
    if has_can and not has_i2c:
        domain = "can"
    elif has_mosfet and not has_i2c and not has_can:
        domain = "mosfet"
    elif has_i2c:
        domain = "i2c"
    else:
        domain = "generic"

    # Build ExtractedCodeParam badges matching frontend CodeTool display
    primary_file = firmware_files[0].path if firmware_files else "src/main.cpp"
    if domain == "i2c":
        if i2c_addr:
            extracted_params.append(
                ExtractedCodeParam(
                    label="I2C 目標地址",
                    value=i2c_addr,
                    status="warn" if i2c_addr != "0x76" else "ok",
                    file=i2c_addr_file or primary_file,
                    line=i2c_addr_line,
                )
            )
        if i2c_clock_hz is not None:
            freq_label = f"{i2c_clock_hz / 1_000_000:.2f} MHz" if i2c_clock_hz >= 1_000_000 else f"{i2c_clock_hz / 1000:g} kHz"
            extracted_params.append(
                ExtractedCodeParam(
                    label="I2C 時鐘頻率",
                    value=freq_label,
                    status="fail" if clock_unit_invalid else "ok",
                    file=i2c_clock_file or primary_file,
                    line=i2c_clock_line,
                )
            )
        if sda_gpio is not None or scl_gpio is not None:
            extracted_params.append(
                ExtractedCodeParam(
                    label="SDA / SCL",
                    value=f"GPIO{sda_gpio if sda_gpio is not None else '?'} / GPIO{scl_gpio if scl_gpio is not None else '?'}",
                    status="fail"
                    if (sda_gpio in ESP32_INPUT_ONLY_GPIOS or scl_gpio in ESP32_INPUT_ONLY_GPIOS)
                    else "neutral",
                )
            )
        sensor_name = "BME280" if "bme280" in combined_low else ("AHT20" if "aht20" in combined_low else "I2C Sensor")
        extracted_params.append(ExtractedCodeParam(label="目標感測器", value=sensor_name, status="neutral"))
    elif domain == "can":
        extracted_params.append(
            ExtractedCodeParam(
                label="CAN 位元率",
                value=f"{can_bitrate_kbps or 500} kbps",
                status="ok",
                file=can_file or primary_file,
                line=can_line,
            )
        )
        extracted_params.append(ExtractedCodeParam(label="操作模式", value=can_mode or "TWAI_MODE_NORMAL", status="neutral"))
        extracted_params.append(ExtractedCodeParam(label="收發器型號", value="SN65HVD230", status="neutral"))
    elif domain == "mosfet":
        ctrl_pin = output_pins[0]["gpio"] if output_pins else 25
        extracted_params.append(
            ExtractedCodeParam(
                label="控制腳位",
                value=f"GPIO{ctrl_pin} (3.3V)",
                status="fail" if ctrl_pin in ESP32_INPUT_ONLY_GPIOS else "warn",
                file=output_pins[0]["file"] if output_pins else primary_file,
                line=output_pins[0]["line"] if output_pins else 1,
            )
        )
        if mosfet_part:
            extracted_params.append(
                ExtractedCodeParam(
                    label="MOSFET 型號",
                    value=mosfet_part,
                    status="fail" if mosfet_part.upper() == "IRF540N" else "ok",
                )
            )

    for v in input_only_violations:
        extracted_params.append(
            ExtractedCodeParam(
                label="GPIO 腳位檢查",
                value=f"GPIO{v['gpio']} (Input-Only!)",
                status="fail",
                file=v["file"],
                line=v["line"],
            )
        )

    has_source_code = any(bool(f.content.strip()) for f in firmware_files)

    return {
        "domain": domain,
        "has_source_code": has_source_code,
        "primary_file": primary_file,
        "defines": {k: v[0] for k, v in defines.items()},
        "i2c_addr": i2c_addr,
        "i2c_addr_file": i2c_addr_file or primary_file,
        "i2c_addr_line": i2c_addr_line or 1,
        "i2c_clock_hz": i2c_clock_hz,
        "i2c_clock_file": i2c_clock_file or primary_file,
        "i2c_clock_line": i2c_clock_line or 1,
        "clock_unit_invalid": clock_unit_invalid,
        "sda_gpio": sda_gpio,
        "scl_gpio": scl_gpio,
        "output_pins": output_pins,
        "input_only_violations": input_only_violations,
        "can_bitrate_kbps": can_bitrate_kbps,
        "can_mode": can_mode,
        "can_file": can_file or primary_file,
        "can_line": can_line or 1,
        "mosfet_part": mosfet_part,
        "target_mcu_family": target_mcu_family,
        "strapping_pin_usages": strapping_pin_usages,
        "wifi_active_starts": wifi_active_starts,
        "wifi_stops": wifi_stops,
        "adc2_reads": adc2_reads,
        "uart_bauds": uart_bauds,
        "extracted_code_params": extracted_params,
        "warnings": warnings,
    }
