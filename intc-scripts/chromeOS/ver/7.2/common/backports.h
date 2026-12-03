/*
 * struct system_device_crosststamp::sys_realtime was renamed to sys_systime
 * in 7.2 (upstream 5ccaf1e569f0). Map the new name to the old one.
 */
#define sys_systime sys_realtime
