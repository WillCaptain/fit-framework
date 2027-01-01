/*---------------------------------------------------------------------------------------------
 *  Copyright (c) 2024 Huawei Technologies Co., Ltd. All rights reserved.
 *  This file is a part of the ModelEngine Project.
 *  Licensed under the MIT License. See License.txt in the project root for license information.
 *--------------------------------------------------------------------------------------------*/

package modelengine.fitframework.plugin.support;

import java.sql.Driver;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.Enumeration;
import java.util.List;
import java.util.concurrent.Callable;

/**
 * Helper class defined inside a stopping plugin's {@link PluginClassLoader} so that the
 * {@code @CallerSensitive} {@link DriverManager#getDrivers()} method sees and deregisters
 * JDBC drivers loaded by that plugin's ClassLoader (matching Tomcat's {@code JdbcLeakPrevention}).
 *
 * @since 2027-01-01
 */
public final class PluginJdbcDriverCleaner implements Callable<Integer> {
    /** Public no-arg constructor for reflective instantiation inside the target ClassLoader. */
    public PluginJdbcDriverCleaner() {}

    @Override
    public Integer call() {
        ClassLoader myLoader = this.getClass().getClassLoader();
        List<Driver> toRemove = new ArrayList<>();
        Enumeration<Driver> drivers = DriverManager.getDrivers();
        while (drivers.hasMoreElements()) {
            Driver driver = drivers.nextElement();
            if (driver.getClass().getClassLoader() == myLoader) {
                toRemove.add(driver);
            }
        }
        int removed = 0;
        for (Driver driver : toRemove) {
            try {
                DriverManager.deregisterDriver(driver);
                removed++;
            } catch (SQLException ignored) {
                // Best-effort cleanup during plugin shutdown
            }
        }
        return removed;
    }
}
