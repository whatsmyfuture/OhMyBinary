package omb;

/** Crisp 1-line technical x86/x64 instruction semantics for smart newcomers & quick verification. */
final class InsnExplain {
    private InsnExplain() {}

    static String describe(Listing.Line line) {
        if (line == null) return "";
        String op = line.op();
        if (I18n.isEnglish()) return describeEn(op, line.args());
        if (op.startsWith("cmov")) return "조건(" + condName(op.substring(4)) + ") 성립 시에만 복사 (분기 없는 선택)";
        if (op.startsWith("set")) return "조건(" + condName(op.substring(3)) + ") 결과를 1바이트(0 또는 1)로 저장";
        if (op.startsWith("j") && !op.equals("jmp")) return "조건 분기: " + condName(op.substring(1)) + "이면 대상으로 점프";
        if (op.startsWith("rep ")) return "RCX 횟수만큼 문자열/메모리 블록 반복 연산 (memcpy/memset 패턴)";
        return switch (op) {
            case "mov", "movabs" -> "값 복사 (플래그 변경 없음)";
            case "lea" -> "메모리를 읽지 않고 유효 주소(또는 산술식)만 계산해 저장";
            case "movzx" -> "작은 값을 0으로 채워 상위 비트를 확장 복사 (unsigned 확장)";
            case "movsx", "movsxd" -> "부호 비트를 유지하며 상위 비트로 확장 복사 (signed 확장)";
            case "cmp" -> "좌변 - 우변을 계산해 결과는 버리고 비교 플래그(ZF/CF/SF/OF)만 갱신";
            case "test" -> "비트 AND 후 결과는 버리고 0 여부(ZF)/부호(SF) 플래그만 갱신";
            case "jmp" -> "무조건 분기 (직접 점프 또는 레지스터/테이블 간접 점프)";
            case "call" -> "반환 주소를 스택에 저장하고 대상 함수 호출 (반환값은 보통 RAX)";
            case "ret" -> "스택에서 반환 주소를 꺼내 호출자로 복귀";
            case "push" -> "RSP를 감소시키고 값을 스택에 저장";
            case "pop" -> "스택 최상단 값을 꺼내고 RSP를 증가";
            case "leave" -> "스택 프레임 정리 (RSP = RBP; pop RBP)";
            case "add" -> "덧셈 (dst += src, 산술 플래그 갱신)";
            case "sub" -> "뺄셈 (dst -= src, 산술 플래그 갱신)";
            case "adc" -> "캐리(CF) 포함 덧셈 (다중 정밀도 연산)";
            case "sbb" -> "빌림(CF) 포함 뺄셈";
            case "imul" -> "부호 있는 정수 곱셈";
            case "mul" -> "부호 없는 곱셈 (RDX:RAX = RAX * src)";
            case "idiv" -> "부호 있는 나눗셈 (몫 RAX, 나머지 RDX)";
            case "div" -> "부호 없는 나눗셈 (몫 RAX, 나머지 RDX)";
            case "inc" -> "1 증가 (CF 제외 플래그 갱신)";
            case "dec" -> "1 감소 (CF 제외 플래그 갱신)";
            case "neg" -> "2의 보수 부호 반전 (dst = -dst)";
            case "not" -> "비트 반전 (dst = ~dst, 플래그 변경 없음)";
            case "and" -> "비트 AND (마스크 추출 / 하위 비트 필터)";
            case "or" -> "비트 OR (플래그/비트 켜기)";
            case "xor", "pxor", "xorps", "xorpd" -> line.args().contains(", ") && sameOps(line.args())
                ? "자기 자신 XOR → 레지스터를 0으로 초기화" : "비트 XOR (차이 비교 / 암호화·마스크 연산)";
            case "shl", "sal" -> "왼쪽 비트 시프트 (2^n 곱셈과 동치)";
            case "shr" -> "논리 오른쪽 시프트 (부호 없는 2^n 나눗셈, 상위 0 채움)";
            case "sar" -> "산술 오른쪽 시프트 (부호 비트 유지 2^n 나눗셈)";
            case "rol", "ror" -> "비트 순환 회전 (암호화/해시/난독화에서 자주 사용)";
            case "cdqe" -> "EAX(32비트)를 RAX(64비트)로 부호 확장";
            case "cdq", "cqo" -> "나눗셈 전 부호 비트를 EDX/RDX 전체로 확장";
            case "xchg" -> "두 피연산자 값 교환";
            case "bswap" -> "바이트 순서(엔디안) 뒤집기";
            case "bt", "bts", "btr", "btc" -> "특정 비트 위치를 검사/변경해 CF에 반영";
            case "bsf", "bsr", "tzcnt", "lzcnt", "popcnt" -> "비트 스캔 / 설정된 비트 개수 계산";
            case "lahf", "sahf" -> "EFLAGS 하위 바이트 ↔ AH 복사 (난독화 플래그 조작에 빈출)";
            case "nop", "endbr64", "endbr32" -> "실행 효과 없음 (정렬 패딩 또는 CET 간접분기 착지점)";
            case "int3" -> "소프트웨어 브레이크포인트 / 함수 패딩 트랩";
            case "ud2" -> "의도적 불법 명령 트랩 (도달 불가/패닉/오버플로 종료)";
            case "syscall" -> "커널 시스템 콜 직접 호출";
            case "movaps", "movups", "movdqa", "movdqu" -> "128비트 XMM 벡터 데이터 이동";
            case "movss", "movsd" -> "단정밀도(float) / 배정밀도(double) 스칼라 이동";
            case "addss", "addsd", "subss", "subsd", "mulss", "mulsd", "divss", "divsd" -> "부동소수점 사칙연산";
            case "ucomiss", "ucomisd", "comiss", "comisd" -> "부동소수점 비교 → EFLAGS 갱신";
            case "ptest", "pcmpgtd", "pcmpeqd", "movmskpd", "movmskps", "pextrq" -> "SIMD(XMM) 비교·마스크 추출 (벡터화 또는 난독화 불투명 분기)";
            default -> "";
        };
    }

    private static String describeEn(String op, String args) {
        if (op.startsWith("cmov")) return "Conditional move if " + condNameEn(op.substring(4)) + " (branchless select)";
        if (op.startsWith("set")) return "Set byte to 1 if " + condNameEn(op.substring(3)) + ", else 0";
        if (op.startsWith("j") && !op.equals("jmp")) return "Conditional jump if " + condNameEn(op.substring(1));
        if (op.startsWith("rep ")) return "Repeat string/memory operation RCX times (memcpy/memset pattern)";
        return switch (op) {
            case "mov", "movabs" -> "Copy value (flags unchanged)";
            case "lea" -> "Load effective address / arithmetic without reading memory";
            case "movzx" -> "Zero-extend smaller operand into wider destination (unsigned)";
            case "movsx", "movsxd" -> "Sign-extend smaller operand into wider destination (signed)";
            case "cmp" -> "Compute lhs - rhs and update comparison flags (ZF/CF/SF/OF)";
            case "test" -> "Bitwise AND and update zero (ZF) / sign (SF) flags";
            case "jmp" -> "Unconditional jump (direct or indirect)";
            case "call" -> "Push return address and call target function (return value in RAX)";
            case "ret" -> "Pop return address from stack and return to caller";
            case "push" -> "Decrement RSP and store value on stack";
            case "pop" -> "Load value from stack top and increment RSP";
            case "leave" -> "Tear down stack frame (RSP = RBP; pop RBP)";
            case "add" -> "Add (dst += src, updates arithmetic flags)";
            case "sub" -> "Subtract (dst -= src, updates arithmetic flags)";
            case "adc" -> "Add with carry (CF)";
            case "sbb" -> "Subtract with borrow (CF)";
            case "imul" -> "Signed integer multiply";
            case "mul" -> "Unsigned multiply (RDX:RAX = RAX * src)";
            case "idiv" -> "Signed divide (quotient RAX, remainder RDX)";
            case "div" -> "Unsigned divide (quotient RAX, remainder RDX)";
            case "inc" -> "Increment by 1 (preserves CF)";
            case "dec" -> "Decrement by 1 (preserves CF)";
            case "neg" -> "Two's-complement negate (dst = -dst)";
            case "not" -> "Bitwise NOT (dst = ~dst, flags unchanged)";
            case "and" -> "Bitwise AND (mask/clear bits)";
            case "or" -> "Bitwise OR (set bits)";
            case "xor", "pxor", "xorps", "xorpd" -> args.contains(", ") && sameOps(args)
                ? "Zero register idiom (reg ^ reg == 0)" : "Bitwise XOR";
            case "shl", "sal" -> "Shift left (multiply by 2^n)";
            case "shr" -> "Logical shift right (unsigned divide by 2^n)";
            case "sar" -> "Arithmetic shift right (signed divide by 2^n)";
            case "rol", "ror" -> "Bitwise rotate (common in crypto/hash/obfuscation)";
            case "cdqe" -> "Sign-extend EAX (32-bit) into RAX (64-bit)";
            case "cdq", "cqo" -> "Sign-extend EAX/RAX into EDX:EAX / RDX:RAX before idiv";
            case "xchg" -> "Exchange two operands";
            case "bswap" -> "Reverse byte order (endian swap)";
            case "bt", "bts", "btr", "btc" -> "Test / modify bit index into CF";
            case "bsf", "bsr", "tzcnt", "lzcnt", "popcnt" -> "Bit scan / population count";
            case "lahf", "sahf" -> "Copy low EFLAGS byte <-> AH";
            case "nop", "endbr64", "endbr32" -> "No operation (alignment padding or Intel CET landing pad)";
            case "int3" -> "Software breakpoint / padding trap";
            case "ud2" -> "Intentional undefined-instruction trap (unreachable/panic)";
            case "syscall" -> "Direct kernel system call";
            case "movaps", "movups", "movdqa", "movdqu" -> "128-bit XMM vector move";
            case "movss", "movsd" -> "Scalar float/double move";
            case "addss", "addsd", "subss", "subsd", "mulss", "mulsd", "divss", "divsd" -> "Scalar floating-point arithmetic";
            case "ucomiss", "ucomisd", "comiss", "comisd" -> "Floating-point compare -> EFLAGS";
            case "ptest", "pcmpgtd", "pcmpeqd", "movmskpd", "movmskps", "pextrq" -> "SIMD (XMM) compare/mask extract";
            default -> "";
        };
    }

    private static String condNameEn(String cc) {
        return switch (cc) {
            case "e", "z" -> "equal (==, ZF=1)";
            case "ne", "nz" -> "not equal (!=, ZF=0)";
            case "b", "c", "nae" -> "below (unsigned <, CF=1)";
            case "be", "na" -> "below or equal (unsigned <=)";
            case "a", "nbe" -> "above (unsigned >)";
            case "ae", "nb", "nc" -> "above or equal (unsigned >=, CF=0)";
            case "l", "nge" -> "less (signed <)";
            case "le", "ng" -> "less or equal (signed <=)";
            case "g", "nle" -> "greater (signed >)";
            case "ge", "nl" -> "greater or equal (signed >=)";
            case "s" -> "negative (SF=1)";
            case "ns" -> "non-negative (SF=0)";
            case "o" -> "overflow (OF=1)";
            case "no" -> "no overflow (OF=0)";
            default -> cc;
        };
    }

    private static boolean sameOps(String args) {
        String[] p = args.split(", ");
        return p.length == 2 && p[0].equals(p[1]);
    }

    private static String condName(String cc) {
        return switch (cc) {
            case "e", "z" -> "같음 (==, ZF=1)";
            case "ne", "nz" -> "다름 (!=, ZF=0)";
            case "b", "c", "nae" -> "작음 (unsigned <, CF=1)";
            case "be", "na" -> "작거나 같음 (unsigned <=)";
            case "a", "nbe" -> "큼 (unsigned >)";
            case "ae", "nb", "nc" -> "크거나 같음 (unsigned >=, CF=0)";
            case "l", "nge" -> "작음 (signed <)";
            case "le", "ng" -> "작거나 같음 (signed <=)";
            case "g", "nle" -> "큼 (signed >)";
            case "ge", "nl" -> "크거나 같음 (signed >=)";
            case "s" -> "음수 (SF=1)";
            case "ns" -> "양수/0 (SF=0)";
            case "o" -> "오버플로 (OF=1)";
            case "no" -> "오버플로 아님 (OF=0)";
            default -> cc;
        };
    }
}
