/*---------------------------------------------------------------------------------------------
 *  Copyright (c) 2024 Huawei Technologies Co., Ltd. All rights reserved.
 *  This file is a part of the ModelEngine Project.
 *  Licensed under the MIT License. See License.txt in the project root for license information.
 *--------------------------------------------------------------------------------------------*/

package modelengine.fitframework.plugin.sandbox;

/**
 * Thrown when a FIT plugin attempts to define or load a class or call a method forbidden by
 * its active {@link PluginSandboxPolicy}.
 *
 * @since 2027-01-01
 */
public class PluginSandboxViolationException extends SecurityException {
    private static final long serialVersionUID = 1L;

    /** Category of sandbox rule violated. */
    public enum ViolationType {
        BLOCKED_CLASS,
        BLOCKED_METHOD_CALL,
        BLOCKED_NATIVE_LOAD,
        BLOCKED_FILESYSTEM,
        BLOCKED_REFLECTION,
        BLOCKED_ENV,
        INVALID_BYTECODE
    }

    private final String pluginName;
    private final String targetClass;
    private final ViolationType violationType;

    /**
     * Creates a new sandbox violation exception.
     *
     * @param pluginName Name of the offending plugin (may be empty).
     * @param targetClass Class being defined or loaded when the violation occurred.
     * @param violationType Rule category violated.
     * @param message Human-readable description of the violation.
     */
    public PluginSandboxViolationException(
            String pluginName,
            String targetClass,
            ViolationType violationType,
            String message) {
        super(message);
        this.pluginName = pluginName == null ? "" : pluginName;
        this.targetClass = targetClass == null ? "" : targetClass;
        this.violationType = violationType == null ? ViolationType.BLOCKED_CLASS : violationType;
    }

    public String pluginName() {
        return this.pluginName;
    }

    public String targetClass() {
        return this.targetClass;
    }

    public ViolationType violationType() {
        return this.violationType;
    }
}
