/* SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause */
/*
 * Copyright (C) 2026 Intel Corporation
 *
 * USB transport common definitions — internal to usb/.
 */

#ifndef __iwl_usb_h__
#define __iwl_usb_h__

#include <linux/usb.h>
#include "iwl-trans.h"

/**
 * struct iwl_trans_usb - USB transport specific data
 *
 * @trans: pointer to the generic transport structure
 * @usb_intf: pointer to the USB interface
 */
struct iwl_trans_usb {
	struct iwl_trans *trans;
	struct usb_interface *usb_intf;
};

static inline struct iwl_trans_usb *
IWL_TRANS_GET_USB_TRANS(struct iwl_trans *trans)
{
	return (void *)trans->trans_specific;
}

#endif /* __iwl_usb_h__ */
