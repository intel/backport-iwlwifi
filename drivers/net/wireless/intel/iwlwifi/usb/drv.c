// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/*
 * Copyright (C) 2026 Intel Corporation
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt
#define dev_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/module.h>
#include <linux/usb.h>

#include "iwl-drv.h"
#include "iwl-trans.h"
#include "iwl-debug.h"
#include "iwl-config.h"
#include "iwl-csr.h"

#include "usb.h"
#include "flp.h"

static void iwl_init_usb_trans(struct iwl_trans *trans,
			       struct usb_interface *usb_intf)
{
	struct iwl_trans_usb *trans_usb = IWL_TRANS_GET_USB_TRANS(trans);

	trans_usb->trans = trans;
	trans_usb->usb_intf = usb_intf;
}

static const struct iwl_trans_ops iwl_trans_usb_ops = {};

/*
 * TODO: remove once transition to DNJU is complete.
 */
static void iwl_usb_select_mac_cfg(struct iwl_trans *trans, u32 hw_rev)
{
	if (IS_ENABLED(CPTCFG_IWLWIFI_SIMULATION))
		return;

	if (CSR_HW_REV_TYPE(hw_rev) == IWL_CFG_MAC_TYPE_GL)
		trans->mac_cfg = &iwl_gl_mac_cfg;
}

static int iwl_usb_op_probe(struct usb_interface *usb_intf,
			    const struct iwl_mac_cfg *cfg)
{
	struct iwl_trans_info info = {
		.bus_type = IWL_BUS_TYPE_USB,
	};
	struct iwl_trans *trans;

	/* TODO: handle multiple interfaces */

	trans = iwl_trans_alloc(sizeof(struct iwl_trans_usb), &usb_intf->dev,
				&iwl_trans_usb_ops, cfg);
	if (!trans)
		return -ENOMEM;

	iwl_init_usb_trans(trans, usb_intf);

	usb_set_intfdata(usb_intf, trans);

	/* get device and subdevice id */
	/* info.hw_id = (pdev->device << 16) + pdev->subsystem_device; */

	/* get hw_base (BAR0)? or let UTM care */

	/* Read CSR_HW_REV and CSR_HW_RF_ID */

	/* TODO: remove once transition to DNJU is complete. */
	iwl_usb_select_mac_cfg(trans, info.hw_rev);

	iwl_trans_set_info(trans, &info);

	/* get NIC ownership */;

	/* Activate NIC */

	/* Grab NIC access and
	 * get_crf_id (mess over AUX prph)
	 * blank OTP?
	 * iwl_pcie_check_me_status ?
	 */

	/* find dev info */

	/* simulation */

	/* debugfs */

	/* product reset ?*/

	/* We'll add this when the full flow will be supported */

	/* TODO: iwl_drv_start(trans) */

	dev_info(&usb_intf->dev, "Second enumeration completed\n");
	return 0;
}

static void iwl_usb_op_disconnect(struct usb_interface *usb_intf)
{
	struct iwl_trans *trans = usb_get_intfdata(usb_intf);

	usb_set_intfdata(usb_intf, NULL);
	iwl_trans_free(trans);
}

static const struct usb_device_id iwl_usb_device_table[] = {

	/* This is the Firmware Load Protocol device without OTP */
	{ USB_DEVICE(0x8087, 0x0D44), .driver_info = (unsigned long)NULL, },
	/* This is the Firmware Load Protocol device with OTP */
	{ USB_DEVICE(0x8087, 0x0D46), .driver_info = (unsigned long)NULL, },


	/* This PID is wrong and will be removed once UTM aligns */
	{ USB_DEVICE_INTERFACE_NUMBER(0x8087, 0x0D45, 1),
		.driver_info = (unsigned long)&iwl_sc_mac_cfg, },

	/* This is the actual WiFi device */
	{ USB_DEVICE_INTERFACE_NUMBER(0x8087, 0x0D47, 1),
		.driver_info = (unsigned long)&iwl_sc_mac_cfg, },
	{ 0, }
};

MODULE_DEVICE_TABLE(usb, iwl_usb_device_table);

#ifdef CPTCFG_IWLWIFI_PRE_SILICON_SUPPORT
static bool flp_only;
module_param_named(flp_only, flp_only, bool, S_IRUGO);

static void iwl_usb_set_pre_si_factors(void)
{
#ifdef CPTCFG_IWLWIFI_FPGA
	iwl_timeout_factor = 20;
	iwl_delay_factor = 1;
	iwl_pre_si_fpga = 1;
	pr_info("iwlwifi - Pre_SI: FPGA compilation timeout=%d, delay=%d\n",
	        iwl_timeout_factor, iwl_delay_factor);
#endif
#ifdef CPTCFG_IWLWIFI_SLE
	iwl_timeout_factor = 1500;
	iwl_delay_factor = 50;
	pr_info("iwlwifi - Pre_SI: SLE compilation timeout=%d, delay=%d\n",
	        iwl_timeout_factor, iwl_delay_factor);
#endif
#ifdef CPTCFG_IWLWIFI_ESL
	iwl_timeout_factor = 150;
	iwl_delay_factor = 1;
	pr_info("iwlwifi - Pre_SI: ESL compilation timeout=%d, delay=%d\n",
		iwl_timeout_factor, iwl_delay_factor);
#endif
}
#endif

static int iwl_usb_probe(struct usb_interface *usb_intf,
			 const struct usb_device_id *id)
{
	struct usb_device *udev = interface_to_usbdev(usb_intf);
	int ret;

	udev = usb_get_dev(udev);

#ifdef CPTCFG_IWLWIFI_PRE_SILICON_SUPPORT
	iwl_usb_set_pre_si_factors();

	if (flp_only && id->driver_info)
		return 0;
#endif

	if (udev->speed < USB_SPEED_SUPER) {
		dev_err(&usb_intf->dev,
			"Not supporting speed: %d\n", udev->speed);

		/* Do not fail the enumeration on purpose, just ignore.
		 * Do not put the device, we'll put it in disconnect.
		 */
		return 0;
	}

	if (!id->driver_info)
		ret = iwl_flp_probe(usb_intf);
	else
		ret = iwl_usb_op_probe(usb_intf,
				       (const void *)id->driver_info);

	if (ret)
		usb_put_dev(udev);
	return ret;
}

static void iwl_usb_disconnect(struct usb_interface *usb_intf)
{
	struct usb_device *udev = interface_to_usbdev(usb_intf);

	dev_info(&usb_intf->dev, "Good bye\n");

	/* FLP doesn't set the intfdata and FLP doesn't do
	 * anything upon disconnect.
	 */
	if (usb_get_intfdata(usb_intf))
		iwl_usb_op_disconnect(usb_intf);

	usb_put_dev(udev);
}

static struct usb_driver iwl_usb_driver = {
	.name = DRV_NAME,
	.id_table = iwl_usb_device_table,
	.probe = iwl_usb_probe,
	.disconnect = iwl_usb_disconnect,
};

int __must_check iwl_usb_register_driver(void)
{
	int ret = usb_register(&iwl_usb_driver);

	if (ret)
		pr_err("Unable to initialize USB module\n");

	return ret;
}

void iwl_usb_unregister_driver(void)
{
	usb_deregister(&iwl_usb_driver);
}
