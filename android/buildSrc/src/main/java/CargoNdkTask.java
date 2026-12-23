import java.io.File;
import java.util.ArrayList;
import java.util.List;
import javax.inject.Inject;
import org.gradle.api.DefaultTask;
import org.gradle.api.file.ConfigurableFileCollection;
import org.gradle.api.file.DirectoryProperty;
import org.gradle.api.file.FileSystemOperations;
import org.gradle.api.provider.ListProperty;
import org.gradle.api.provider.Property;
import org.gradle.api.tasks.Input;
import org.gradle.api.tasks.InputFiles;
import org.gradle.api.tasks.Internal;
import org.gradle.api.tasks.OutputDirectory;
import org.gradle.api.tasks.PathSensitive;
import org.gradle.api.tasks.PathSensitivity;
import org.gradle.api.tasks.TaskAction;
import org.gradle.process.ExecOperations;

/**
 * Cross-compiles one Rust crate for every Android ABI with cargo-ndk, so the
 * package always carries native code built from the sources in this checkout,
 * never a stale prebuilt {@code .so}.
 *
 * <p>Java, because buildSrc compiles it without fetching any plugin.
 */
public abstract class CargoNdkTask extends DefaultTask {
    @OutputDirectory
    public abstract DirectoryProperty getOutputDir();

    @InputFiles
    @PathSensitive(PathSensitivity.RELATIVE)
    public abstract ConfigurableFileCollection getRustSources();

    /** The package to build, which must have a {@code cdylib} target. */
    @Input
    public abstract Property<String> getCrate();

    @Input
    public abstract ListProperty<String> getAbis();

    @Internal
    public abstract DirectoryProperty getWorkspaceDir();

    @Internal
    public abstract DirectoryProperty getNdkDir();

    @Inject
    protected abstract ExecOperations getExecOps();

    @Inject
    protected abstract FileSystemOperations getFiles();

    @TaskAction
    public void build() {
        File out = getOutputDir().get().getAsFile();
        getFiles().delete(spec -> spec.delete(out));
        out.mkdirs();
        List<String> args = new ArrayList<>(List.of("cargo", "ndk"));
        for (String abi : getAbis().get()) {
            args.addAll(List.of("-t", abi));
        }
        args.addAll(List.of(
                "-o", out.getAbsolutePath(), "build", "-p", getCrate().get(), "--release"));
        getExecOps().exec(spec -> {
            spec.setWorkingDir(getWorkspaceDir().get().getAsFile());
            spec.environment("ANDROID_NDK_HOME", getNdkDir().get().getAsFile().getAbsolutePath());
            spec.commandLine(args);
        });
    }
}
