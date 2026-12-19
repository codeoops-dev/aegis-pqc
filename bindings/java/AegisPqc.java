// AEGIS-PQC Java 22+ Binding using Foreign Function & Memory (FFM / Panama) API — zero JNI C glue!
package io.aegispqc;

import java.lang.foreign.*;
import java.lang.invoke.MethodHandle;
import java.nio.file.Path;

public final class AegisPqc implements AutoCloseable {
    private static final Linker LINKER = Linker.nativeLinker();

    private final Arena arena;
    private final MemorySegment policyHandle;
    private final MethodHandle policyDestroy;
    private final MethodHandle policyEpoch;
    private final MethodHandle policyMode;
    private final MethodHandle selectSigSuite;
    private final MethodHandle applyAlgoUpdate;

    public AegisPqc(Path sharedLibPath) throws Throwable {
        this.arena = Arena.ofConfined();
        SymbolLookup lib = SymbolLookup.libraryLookup(sharedLibPath, arena);

        MethodHandle policyCreate = LINKER.downcallHandle(
            lib.find("aegis_policy_create").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.ADDRESS)
        );
        this.policyDestroy = LINKER.downcallHandle(
            lib.find("aegis_policy_destroy").orElseThrow(),
            FunctionDescriptor.ofVoid(ValueLayout.ADDRESS)
        );
        this.policyEpoch = LINKER.downcallHandle(
            lib.find("aegis_policy_epoch").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.JAVA_LONG, ValueLayout.ADDRESS)
        );
        this.policyMode = LINKER.downcallHandle(
            lib.find("aegis_policy_mode").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.JAVA_BYTE, ValueLayout.ADDRESS)
        );
        this.selectSigSuite = LINKER.downcallHandle(
            lib.find("aegis_pqc_select_sig_suite").orElseThrow(),
            FunctionDescriptor.of(ValueLayout.JAVA_BYTE, ValueLayout.ADDRESS, ValueLayout.JAVA_BYTE)
        );
        this.applyAlgoUpdate = LINKER.downcallHandle(
            lib.find("aegis_policy_apply_algo_update").orElseThrow(),
            FunctionDescriptor.of(
                ValueLayout.JAVA_INT,
                ValueLayout.ADDRESS, ValueLayout.JAVA_LONG, ValueLayout.JAVA_BYTE, ValueLayout.JAVA_BYTE
            )
        );

        this.policyHandle = (MemorySegment) policyCreate.invokeExact();
    }

    public long epoch() throws Throwable { return (long) policyEpoch.invokeExact(policyHandle); }
    public byte mode() throws Throwable { return (byte) policyMode.invokeExact(policyHandle); }
    public byte selectSigSuite(byte profile) throws Throwable { return (byte) selectSigSuite.invokeExact(policyHandle, profile); }

    public void applyAlgoUpdate(long newEpoch, byte algo, byte status) throws Throwable {
        int rc = (int) applyAlgoUpdate.invokeExact(policyHandle, newEpoch, algo, status);
        if (rc != 0) throw new IllegalStateException("AEGIS-PQC SPARK policy rejected update: " + rc);
    }

    @Override
    public void close() {
        try {
            policyDestroy.invokeExact(policyHandle);
        } catch (Throwable ignored) {
        } finally {
            arena.close();
        }
    }
}
