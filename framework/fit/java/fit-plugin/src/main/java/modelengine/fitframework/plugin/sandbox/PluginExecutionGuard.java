/*---------------------------------------------------------------------------------------------
 *  Copyright (c) 2024 Huawei Technologies Co., Ltd. All rights reserved.
 *  This file is a part of the ModelEngine Project.
 *  Licensed under the MIT License. See License.txt in the project root for license information.
 *--------------------------------------------------------------------------------------------*/

package modelengine.fitframework.plugin.sandbox;

import java.time.Duration;
import java.util.Objects;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Runtime execution guard that runs a plugin invocation with a bounded wall-clock timeout and
 * clean interruption so a hung or runaway plugin cannot starve host request threads.
 *
 * @since 2027-01-01
 */
public final class PluginExecutionGuard implements AutoCloseable {
    private static final AtomicInteger THREAD_SEQ = new AtomicInteger(1);

    private final ExecutorService executor;
    private final Duration defaultTimeout;

    /**
     * Creates a guard with the given default invocation timeout.
     *
     * @param defaultTimeout Maximum time allowed per plugin invocation.
     */
    public PluginExecutionGuard(Duration defaultTimeout) {
        this.defaultTimeout = Objects.requireNonNull(defaultTimeout, "defaultTimeout");
        if (defaultTimeout.isZero() || defaultTimeout.isNegative()) {
            throw new IllegalArgumentException("defaultTimeout must be positive");
        }
        this.executor = Executors.newCachedThreadPool(runnable -> {
            Thread t = new Thread(runnable, "fit-plugin-sandbox-" + THREAD_SEQ.getAndIncrement());
            t.setDaemon(true);
            return t;
        });
    }

    /**
     * Executes {@code task} inside the guarded pool using the default timeout.
     *
     * @param pluginName Plugin name for diagnostics.
     * @param pluginClassLoader Context ClassLoader to bind during execution (optional).
     * @param task Invocation to run.
     * @param <T> Return type.
     * @return Result of {@code task}.
     * @throws TimeoutException if execution exceeds the timeout.
     * @throws Exception if {@code task} throws an exception.
     */
    public <T> T execute(String pluginName, ClassLoader pluginClassLoader, Callable<T> task) throws Exception {
        return this.execute(pluginName, pluginClassLoader, this.defaultTimeout, task);
    }

    /**
     * Executes {@code task} inside the guarded pool with an explicit timeout.
     */
    public <T> T execute(
            String pluginName,
            ClassLoader pluginClassLoader,
            Duration timeout,
            Callable<T> task) throws Exception {
        Objects.requireNonNull(task, "task");
        Duration effective = (timeout == null || timeout.isZero() || timeout.isNegative())
                ? this.defaultTimeout
                : timeout;
        Future<T> future = this.executor.submit(() -> {
            ClassLoader prev = Thread.currentThread().getContextClassLoader();
            if (pluginClassLoader != null) {
                Thread.currentThread().setContextClassLoader(pluginClassLoader);
            }
            try {
                return task.call();
            } finally {
                Thread.currentThread().setContextClassLoader(prev);
            }
        });
        try {
            return future.get(effective.toMillis(), TimeUnit.MILLISECONDS);
        } catch (TimeoutException te) {
            future.cancel(true);
            throw new TimeoutException("Plugin '" + (pluginName == null ? "" : pluginName)
                    + "' exceeded execution timeout of " + effective.toMillis() + " ms.");
        } catch (ExecutionException ee) {
            Throwable cause = ee.getCause();
            if (cause instanceof Exception ex) {
                throw ex;
            }
            if (cause instanceof Error err) {
                throw err;
            }
            throw new RuntimeException(cause);
        } catch (InterruptedException ie) {
            future.cancel(true);
            Thread.currentThread().interrupt();
            throw ie;
        }
    }

    @Override
    public void close() {
        this.executor.shutdownNow();
    }
}
