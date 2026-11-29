package com.sultansharifi.velochat;

import android.content.ComponentName;
import android.content.pm.PackageManager;
import com.getcapacitor.JSArray;
import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;
import java.util.Arrays;
import java.util.List;

/**
 * Switches the launcher icon and name between the activity-aliases declared in
 * AndroidManifest.xml (IconDefault, IconSettings, ...). Exactly one alias is
 * enabled at a time.
 */
@CapacitorPlugin(name = "AppIcon")
public class AppIconPlugin extends Plugin {

    private static final List<String> ICONS =
            Arrays.asList("default", "settings", "calculator", "notes", "weather", "clock");

    private ComponentName alias(String icon) {
        String pkg = getContext().getPackageName();
        String suffix = Character.toUpperCase(icon.charAt(0)) + icon.substring(1);
        return new ComponentName(pkg, pkg + ".Icon" + suffix);
    }

    private String currentIcon() {
        PackageManager pm = getContext().getPackageManager();
        for (String icon : ICONS) {
            if (icon.equals("default")) continue;
            if (pm.getComponentEnabledSetting(alias(icon)) == PackageManager.COMPONENT_ENABLED_STATE_ENABLED) {
                return icon;
            }
        }
        return "default";
    }

    @PluginMethod
    public void getIcon(PluginCall call) {
        JSObject result = new JSObject();
        result.put("icon", currentIcon());
        JSArray list = new JSArray();
        for (String icon : ICONS) list.put(icon);
        result.put("icons", list);
        call.resolve(result);
    }

    @PluginMethod
    public void setIcon(PluginCall call) {
        String icon = call.getString("icon");
        if (icon == null || !ICONS.contains(icon)) {
            call.reject("Unknown icon");
            return;
        }
        PackageManager pm = getContext().getPackageManager();
        // Enable the new alias first so the app never has zero launcher entries.
        pm.setComponentEnabledSetting(alias(icon),
                PackageManager.COMPONENT_ENABLED_STATE_ENABLED, PackageManager.DONT_KILL_APP);
        for (String other : ICONS) {
            if (other.equals(icon)) continue;
            pm.setComponentEnabledSetting(alias(other),
                    PackageManager.COMPONENT_ENABLED_STATE_DISABLED, PackageManager.DONT_KILL_APP);
        }
        JSObject result = new JSObject();
        result.put("icon", icon);
        call.resolve(result);
    }
}
