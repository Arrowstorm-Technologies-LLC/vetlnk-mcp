package xyz.arrowstorm.vetlnk.cli;

import java.io.IOException;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.Callable;
import java.util.function.Function;
import picocli.CommandLine;
import picocli.CommandLine.Command;
import picocli.CommandLine.Option;
import picocli.CommandLine.Parameters;
import picocli.CommandLine.Spec;
import xyz.arrowstorm.vetlnk.core.model.ScanResult;
import xyz.arrowstorm.vetlnk.core.report.Reports;
import xyz.arrowstorm.vetlnk.core.scan.VetlnkService;

/** {@code vetlnk-java}: the Java port's command line. */
@Command(name = "vetlnk-java", mixinStandardHelpOptions = true, version = "vetlnk-java 0.2.0",
        description = "Vet a suspicious link before you click it — safe, read-only by default.",
        subcommands = {VetlnkCli.Scan.class, CommandLine.HelpCommand.class})
public final class VetlnkCli implements Runnable {

    @Spec
    CommandLine.Model.CommandSpec spec;

    @Override
    public void run() {
        spec.commandLine().usage(spec.commandLine().getOut());
    }

    /** Runs the default safe, read-only vetting pass on one or more URLs. */
    @Command(name = "scan", mixinStandardHelpOptions = true,
            description = "Run the default safe, read-only vetting pass on one or more URLs.")
    static final class Scan implements Callable<Integer> {

        @Parameters(index = "0", paramLabel = "URLS", description = "One or more URLs, comma-separated.")
        String urls;

        @Option(names = "--json", paramLabel = "PATH", description = "Write a JSON report to this path.")
        Path jsonOut;

        @Option(names = "--markdown", paramLabel = "PATH", description = "Write a Markdown report to this path.")
        Path markdownOut;

        @Option(names = "--offline",
                description = "URL-string heuristics only: no HTTP requests, no DNS, no plugins.")
        boolean offline;

        @Spec
        CommandLine.Model.CommandSpec spec;

        private final Function<String, ScanResult> scanner;

        Scan(Function<String, ScanResult> scanner) {
            this.scanner = scanner;
        }

        @Override
        public Integer call() throws IOException {
            PrintWriter out = spec.commandLine().getOut();
            List<String> targets = new ArrayList<>();
            for (String part : urls.split(",")) {
                if (!part.strip().isEmpty()) {
                    targets.add(part.strip());
                }
            }
            if (targets.isEmpty()) {
                spec.commandLine().getErr().println("No URLs provided.");
                return 1;
            }
            List<ScanResult> results = new ArrayList<>();
            for (String url : targets) {
                ScanResult result = offline ? VetlnkService.vetOffline(url) : scanner.apply(url);
                results.add(result);
                out.println(Reports.text(result));
                out.flush();
            }
            if (jsonOut != null) {
                Files.writeString(jsonOut, Reports.json(results), StandardCharsets.UTF_8);
                out.println("JSON report written to " + jsonOut);
            }
            if (markdownOut != null) {
                Files.writeString(markdownOut, Reports.markdown(results), StandardCharsets.UTF_8);
                out.println("Markdown report written to " + markdownOut);
            }
            return 0;
        }
    }

    /** Builds the command line with the given scan function (production or test). */
    public static CommandLine commandLine(Function<String, ScanResult> scanner) {
        return new CommandLine(new VetlnkCli(), new CommandLine.IFactory() {
            @Override
            public <K> K create(Class<K> cls) throws Exception {
                if (cls == Scan.class) {
                    return cls.cast(new Scan(scanner));
                }
                return CommandLine.defaultFactory().create(cls);
            }
        });
    }

    public static void main(String[] args) {
        VetlnkService service = VetlnkService.createDefault();
        System.exit(commandLine(service::vet).execute(args));
    }
}
