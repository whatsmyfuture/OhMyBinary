package omb;

import com.github.icedland.iced.x86.FlowControl;

/** Local effects, not reconstructed types, live registers, or a control-flow proof. */
final class Reading {
    private Reading() {}
    static String effect(Image image, Listing.Line line) {
        String op=line.op();
        var parts=line.args().split(", ");
        String dst=parts[0];
        String src=parts.length==2 ? parts[1] : "";
        if (line.call() || line.branch()) {
            String target=line.args();
            if (line.target()!=-1) {
                var range=image.at(line.target());
                if (range!=null) {
                    long delta=line.target()-range.start();
                    target=range.label()+(delta==0 ? "" : "+0x"+Long.toHexString(delta));
                }
            } else target="indirect("+target+")";
            if (line.call()) return "call "+target;
            if (line.flow()==FlowControl.CONDITIONAL_BRANCH) {
                String test=switch (op) {
                    case "je","jz" -> "ZF";
                    case "jne","jnz" -> "!ZF";
                    case "ja" -> "!CF && !ZF";
                    case "jae","jnc" -> "!CF";
                    case "jb","jc" -> "CF";
                    case "jbe" -> "CF || ZF";
                    case "jg" -> "!ZF && SF == OF";
                    case "jge" -> "SF == OF";
                    case "jl" -> "SF != OF";
                    case "jle" -> "ZF || SF != OF";
                    case "js" -> "SF";
                    case "jns" -> "!SF";
                    default -> null;
                };
                return test==null ? raw(line) : "if ("+test+") goto "+target;
            }
            return "goto "+target;
        }
        if (parts.length==2) {
            return switch (op) {
                case "mov","movabs" -> dst+" = "+src;
                case "movsx","movsxd" -> dst+" = sign_extend("+src+")";
                case "movzx" -> dst+" = zero_extend("+src+")";
                case "lea" -> dst+" = address_of("+src+")";
                case "test" -> "flags = test("+dst+" & "+src+")";
                case "cmp" -> "flags = compare("+dst+", "+src+")";
                case "add" -> dst+" += "+src;
                case "sub" -> dst+" -= "+src;
                case "and" -> dst+" &= "+src;
                case "or" -> dst+" |= "+src;
                case "xor" -> src.equals(dst) ? dst+" = 0" : dst+" ^= "+src;
                case "imul" -> dst+" *= "+src;
                default -> raw(line);
            };
        }
        return switch (op) {
            case "ret" -> line.args().isEmpty() ? "return" : raw(line);
            case "push" -> "push("+dst+")";
            case "pop" -> dst+" = pop()";
            case "inc" -> dst+" += 1";
            case "dec" -> dst+" -= 1";
            case "neg" -> dst+" = -"+dst;
            case "not" -> dst+" = ~"+dst;
            default -> raw(line);
        };
    }
    private static String raw(Listing.Line l) { return "asm { "+l.asm()+" }"; }
}
