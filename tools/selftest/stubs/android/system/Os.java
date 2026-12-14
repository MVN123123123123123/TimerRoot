package android.system;

/** Host stub for the two syscalls RunDiagnostics reads. */
public class Os {

    public static final class Uts {
        public String release = "6.1.162-android14-11-g9dd05ae3a1de";
    }

    public static Uts uname() {
        return new Uts();
    }

    public static long sysconf(int name) {
        return 4096;
    }
}
