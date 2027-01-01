/*---------------------------------------------------------------------------------------------
 *  Copyright (c) 2024 Huawei Technologies Co., Ltd. All rights reserved.
 *  This file is a part of the ModelEngine Project.
 *  Licensed under the MIT License. See License.txt in the project root for license information.
 *--------------------------------------------------------------------------------------------*/

package modelengine.fitframework.plugin.sandbox;

import modelengine.fitframework.plugin.sandbox.PluginSandboxViolationException.ViolationType;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;

/**
 * Zero-dependency JVM ClassFile constant-pool verifier invoked before {@code ClassLoader.defineClass}.
 *
 * <p>Scans every {@code CONSTANT_Class}, {@code CONSTANT_Methodref}, and
 * {@code CONSTANT_InterfaceMethodref} entry in the class bytecode against a
 * {@link PluginSandboxPolicy}, rejecting forbidden API references (such as {@code System.exit},
 * {@code Runtime.exec}, {@code ProcessBuilder}, {@code System.loadLibrary},
 * {@code AccessibleObject.setAccessible}, {@code System.getenv}, or {@code java.nio.file.Files})
 * before any static initializer or method in the class can execute.
 *
 * @since 2027-01-01
 */
public final class BytecodeSandboxVerifier {
    private static final int CAFEBABE = 0xCAFEBABE;

    private static final int CONSTANT_UTF8 = 1;
    private static final int CONSTANT_INTEGER = 3;
    private static final int CONSTANT_FLOAT = 4;
    private static final int CONSTANT_LONG = 5;
    private static final int CONSTANT_DOUBLE = 6;
    private static final int CONSTANT_CLASS = 7;
    private static final int CONSTANT_STRING = 8;
    private static final int CONSTANT_FIELDREF = 9;
    private static final int CONSTANT_METHODREF = 10;
    private static final int CONSTANT_INTERFACE_METHODREF = 11;
    private static final int CONSTANT_NAME_AND_TYPE = 12;
    private static final int CONSTANT_METHOD_HANDLE = 15;
    private static final int CONSTANT_METHOD_TYPE = 16;
    private static final int CONSTANT_DYNAMIC = 17;
    private static final int CONSTANT_INVOKE_DYNAMIC = 18;
    private static final int CONSTANT_MODULE = 19;
    private static final int CONSTANT_PACKAGE = 20;

    private BytecodeSandboxVerifier() {}

    /**
     * Verifies raw class bytecode against {@code policy}.
     *
     * @param pluginName Name of the plugin owning this class.
     * @param className Expected binary class name (dot notation).
     * @param bytecode Raw {@code .class} bytes.
     * @param policy Active sandbox policy.
     * @throws PluginSandboxViolationException if the class references any blocked class or method.
     */
    public static void verify(String pluginName, String className, byte[] bytecode, PluginSandboxPolicy policy) {
        if (policy == null || !policy.isEnabled()) {
            return;
        }
        if (bytecode == null || bytecode.length < 10) {
            throw new PluginSandboxViolationException(
                    pluginName, className, ViolationType.INVALID_BYTECODE,
                    "Invalid class bytecode for '" + className + "' (too short).");
        }
        try (DataInputStream in = new DataInputStream(new ByteArrayInputStream(bytecode))) {
            int magic = in.readInt();
            if (magic != CAFEBABE) {
                throw new PluginSandboxViolationException(
                        pluginName, className, ViolationType.INVALID_BYTECODE,
                        "Invalid class magic header for '" + className + "'.");
            }
            in.readUnsignedShort(); // minor_version
            in.readUnsignedShort(); // major_version
            int cpCount = in.readUnsignedShort();

            String[] utf8 = new String[cpCount];
            int[] classNameIdx = new int[cpCount];
            int[] natNameIdx = new int[cpCount];
            List<int[]> methodRefs = new ArrayList<>();

            for (int i = 1; i < cpCount; i++) {
                int tag = in.readUnsignedByte();
                switch (tag) {
                    case CONSTANT_UTF8 -> utf8[i] = in.readUTF();
                    case CONSTANT_INTEGER, CONSTANT_FLOAT -> in.readInt();
                    case CONSTANT_LONG, CONSTANT_DOUBLE -> {
                        in.readLong();
                        i++; // 8-byte constants consume two constant-pool slots
                    }
                    case CONSTANT_CLASS -> classNameIdx[i] = in.readUnsignedShort();
                    case CONSTANT_STRING, CONSTANT_METHOD_TYPE, CONSTANT_MODULE, CONSTANT_PACKAGE ->
                            in.readUnsignedShort();
                    case CONSTANT_FIELDREF -> {
                        in.readUnsignedShort();
                        in.readUnsignedShort();
                    }
                    case CONSTANT_METHODREF, CONSTANT_INTERFACE_METHODREF -> {
                        int cIdx = in.readUnsignedShort();
                        int ntIdx = in.readUnsignedShort();
                        methodRefs.add(new int[] {cIdx, ntIdx});
                    }
                    case CONSTANT_NAME_AND_TYPE -> {
                        natNameIdx[i] = in.readUnsignedShort();
                        in.readUnsignedShort(); // descriptor_index
                    }
                    case CONSTANT_METHOD_HANDLE -> {
                        in.readUnsignedByte();
                        in.readUnsignedShort();
                    }
                    case CONSTANT_DYNAMIC, CONSTANT_INVOKE_DYNAMIC -> {
                        in.readUnsignedShort();
                        in.readUnsignedShort();
                    }
                    default -> throw new PluginSandboxViolationException(
                            pluginName, className, ViolationType.INVALID_BYTECODE,
                            "Unsupported constant-pool tag " + tag + " in '" + className + "'.");
                }
            }

            // 1. Validate all referenced classes
            for (int i = 1; i < cpCount; i++) {
                int nameIdx = classNameIdx[i];
                if (nameIdx <= 0 || nameIdx >= cpCount) {
                    continue;
                }
                String internalName = utf8[nameIdx];
                String normalized = normalizeInternalClassName(internalName);
                if (normalized != null) {
                    policy.checkClassAccess(pluginName, className, normalized);
                }
            }

            // 2. Validate all referenced method calls
            for (int[] ref : methodRefs) {
                int cIdx = ref[0];
                int ntIdx = ref[1];
                if (cIdx <= 0 || cIdx >= cpCount || ntIdx <= 0 || ntIdx >= cpCount) {
                    continue;
                }
                int ownerUtf8Idx = classNameIdx[cIdx];
                int methodUtf8Idx = natNameIdx[ntIdx];
                if (ownerUtf8Idx <= 0 || ownerUtf8Idx >= cpCount
                        || methodUtf8Idx <= 0 || methodUtf8Idx >= cpCount) {
                    continue;
                }
                String owner = normalizeInternalClassName(utf8[ownerUtf8Idx]);
                String methodName = utf8[methodUtf8Idx];
                if (owner != null && methodName != null) {
                    policy.checkMethodCall(pluginName, className, owner, methodName);
                }
            }
        } catch (PluginSandboxViolationException ex) {
            throw ex;
        } catch (IOException ex) {
            throw new PluginSandboxViolationException(
                    pluginName, className, ViolationType.INVALID_BYTECODE,
                    "Failed to inspect bytecode for '" + className + "': " + ex.getMessage());
        }
    }

    private static String normalizeInternalClassName(String raw) {
        if (raw == null || raw.isEmpty()) {
            return null;
        }
        String s = raw;
        // Unwrap array descriptors such as "[Ljava/io/File;" or "[[Ljava/lang/Process;"
        while (s.startsWith("[")) {
            s = s.substring(1);
        }
        if (s.startsWith("L") && s.endsWith(";")) {
            s = s.substring(1, s.length() - 1);
        } else if (s.length() == 1) {
            return null; // primitive array element (I, J, B, etc.)
        }
        return s.replace('/', '.');
    }
}
