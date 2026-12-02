package xyz.arrowstorm.vetlnk.gauntlet;

import java.nio.file.Path;
import java.time.Duration;
import java.util.List;

/**
 * What one {@code gauntlet scan} run produced.
 *
 * @param status     how the process ended
 * @param exitCode   the process exit code; {@code null} when it timed out or never started
 * @param runDir     the {@code --out} directory (reports and logs live here)
 * @param report     the parsed findings.json, or {@code null} when Gauntlet wrote none (usage
 *                   error, internal error, interrupted, timed out)
 * @param outputTail the last lines Gauntlet printed (stdout and stderr together)
 * @param elapsed    wall-clock time
 */
public record GauntletOutcome(Status status, Integer exitCode, Path runDir, GauntletReport report,
                              List<String> outputTail, Duration elapsed) {

    public GauntletOutcome {
        outputTail = List.copyOf(outputTail);
    }

    /** How the gauntlet process ended. */
    public enum Status {
        /** The process exited on its own; see the exit code. */
        EXITED,
        /** The timeout fired; the process tree was stopped and no findings.json exists. */
        TIMED_OUT
    }

    /**
     * Whether the result can be relied on as full coverage: the process exited with 0 or 1, wrote
     * findings.json, and that file says the scan was complete. Exit 1 takes precedence over exit
     * 3 in Gauntlet, so the exit code alone does not tell.
     */
    public boolean complete() {
        return status == Status.EXITED && report != null && (exitCode == 0 || exitCode == 1)
                && report.coverageComplete();
    }

    /** Plain-language meaning of the exit code (Gauntlet 0.2.0 conventions). */
    public String exitMeaning() {
        if (status == Status.TIMED_OUT) {
            return "timed out: the scan was stopped before it finished, so nothing was reported";
        }
        return meaning(exitCode);
    }

    public static String meaning(Integer code) {
        if (code == null) {
            return "no exit code";
        }
        return switch (code) {
            case 0 -> "0: success; no failed or incomplete stage and no open finding at or above fail_on (if one was set)";
            case 1 -> "1: an open finding is at or above fail_on (this takes precedence over 3, so check 'complete')";
            case 2 -> "2: usage, configuration or setup error; nothing was scanned";
            case 3 -> "3: a stage failed or the scan was incomplete; the findings cover only part of the target";
            case 4 -> "4: internal error in gauntlet itself (a bug, not a scan result)";
            case 130 -> "130: interrupted";
            default -> code + ": unexpected exit code (gauntlet older than 0.2.0, or killed by a signal)";
        };
    }
}
