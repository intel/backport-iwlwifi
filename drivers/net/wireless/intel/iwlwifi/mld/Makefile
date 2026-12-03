# SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
obj-$(CPTCFG_IWLMLD)   += iwlmld.o
obj-$(CPTCFG_IWLWIFI_KUNIT_TESTS) += tests/

iwlmld-y += mld.o notif.o mac80211.o fw.o power.o iface.o link.o rx.o mcc.o session-protect.o phy.o
iwlmld-y += scan.o sta.o tx.o coex.o tlc.o agg.o key.o regulatory.o ap.o thermal.o roc.o stats.o
iwlmld-y += low_latency.o rfi.o mlo.o ptp.o time_sync.o ftm-initiator.o ftm-responder.o nan.o
iwlmld-$(CPTCFG_IWLWIFI_DEBUGFS) += debugfs.o
iwlmld-$(CPTCFG_IWLWIFI_LEDS) += led.o
iwlmld-$(CONFIG_PM_SLEEP) += d3.o

# non-upstream things
iwlmld-$(CPTCFG_IWL_VENDOR_CMDS) += vendor-cmd.o
iwlmld-$(CPTCFG_IWLMVM_AX_SOFTAP_TESTMODE) += ax-softap-testmode.o
ccflags-$(CPTCFG_IWLMLD_WONDER) += -I$(BACKPORT_DIR)/include/wonder
iwlmld-$(CPTCFG_IWLMLD_WONDER) += wonder.o wonder-phy.o wonder-mac.o wonder-link.o wonder-sta.o wonder-tx.o

subdir-ccflags-y += -I$(src)/../
