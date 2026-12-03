// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/*
 * Copyright (C) 2026 Intel Corporation
 */
#define pr_fmt(fmt) KBUILD_MODNAME "-flp: " fmt
#define dev_fmt(fmt) KBUILD_MODNAME "-flp: " fmt

#include <linux/firmware.h>
#include <linux/slab.h>
#include <linux/usb.h>

#include "flp.h"
#include "flp-api.h"

#ifdef CPTCFG_IWLWIFI_PRE_SILICON_SUPPORT
#define USB_FLP_TIMEOUT (2000 * iwl_timeout_factor)
#else
#define USB_FLP_TIMEOUT 2000
#endif

#define IWL_FLP_MAX_CMD_SIZE	1024

/*
 * Run one FLP command/response transaction on the EP1 bulk channel
 */
static int iwl_usb_send_flp_cmd(struct usb_interface *usb_intf, u8 opcode,
				const void *in, size_t in_size,
				void *out, size_t out_size)
{
	struct usb_device *udev = interface_to_usbdev(usb_intf);
	const struct iwl_flp_cmd_resp_hdr *resp;
	u8 *buf __free(kfree) = NULL;
	struct iwl_flp_cmd_hdr *hdr;
	int actual_len, ret;
	u16 resp_size;

	if (WARN_ON(sizeof(*hdr) + in_size > IWL_FLP_MAX_CMD_SIZE ||
		    sizeof(*resp) + out_size > IWL_FLP_MAX_CMD_SIZE))
		return -EINVAL;

	/* usb_bulk_msg() needs a DMA-able buffer, so no stack storage here */
	buf = kzalloc(IWL_FLP_MAX_CMD_SIZE, GFP_KERNEL);
	if (!buf)
		return -ENOMEM;

	hdr = (void *)buf;
	hdr->opcode = opcode;
	hdr->len = cpu_to_le16(in_size);
	if (in_size)
		memcpy(buf + sizeof(*hdr), in, in_size);

	ret = usb_bulk_msg(udev, usb_sndbulkpipe(udev, 1),
			   buf, sizeof(*hdr) + in_size, &actual_len,
			   USB_FLP_TIMEOUT);
	if (ret) {
		dev_err(&usb_intf->dev, "failed to send FLP cmd 0x%02x: %d\n",
			opcode, ret);
		return ret;
	}

	/* This is not strictly necessary, because we read only the actual response length,
	 * but just to be on the safe side.
	 */
	memset(buf, 0, IWL_FLP_MAX_CMD_SIZE);

	ret = usb_bulk_msg(udev, usb_rcvbulkpipe(udev, 1),
			   buf, IWL_FLP_MAX_CMD_SIZE, &actual_len,
			   USB_FLP_TIMEOUT);
	if (ret) {
		dev_err(&usb_intf->dev, "failed to recv FLP cmd 0x%02x: %d\n",
			opcode, ret);
		return ret;
	}

	resp = (const void *)buf;

	if (actual_len < sizeof(*resp)) {
		dev_err(&usb_intf->dev,
			"FLP cmd 0x%02x: runt response (%d bytes)\n",
			opcode, actual_len);
		return -EIO;
	}

	if (resp->opcode != opcode) {
		dev_err(&usb_intf->dev,
			"FLP cmd 0x%02x: response for opcode 0x%02x\n",
			opcode, resp->opcode);
		return -EIO;
	}

	if (resp->status != FLP_STATUS_OK) {
		dev_err(&usb_intf->dev, "FLP cmd 0x%02x failed: status %u\n",
			opcode, resp->status);
		return -EIO;
	}

	resp_size = le16_to_cpu(resp->len);

	if (resp_size != out_size ||
	    actual_len < (int)(sizeof(*resp) + resp_size)) {
		dev_err(&usb_intf->dev,
			"FLP cmd 0x%02x: bad response size %u (want %zu, got %d bytes)\n",
			opcode, resp_size, out_size, actual_len);
		return -EIO;
	}

	if (out_size)
		memcpy(out, buf + sizeof(*resp), out_size);

	return 0;
}

/* Command that carries no payload and returns no data beyond its status */
static int iwl_usb_flp_cmd(struct usb_interface *usb_intf, u8 opcode)
{
	return iwl_usb_send_flp_cmd(usb_intf, opcode, NULL, 0, NULL, 0);
}

/* Sizes come from the pointed-to type, so pass a struct pointer */
#define iwl_usb_flp_cmd_with_payload(usb_intf, opcode, cmd)		\
	iwl_usb_send_flp_cmd((usb_intf), (opcode), (cmd),		\
			     sizeof(*(cmd)), NULL, 0)

#define iwl_usb_flp_cmd_with_resp(usb_intf, opcode, resp)		\
	iwl_usb_send_flp_cmd((usb_intf), (opcode), NULL, 0,		\
			     (resp), sizeof(*(resp)))

static void iwl_usb_flp_dump_status(struct usb_interface *usb_intf)
{
	struct iwl_flp_get_status_resp status = {};

	if (!iwl_usb_flp_cmd_with_resp(usb_intf, FLP_GET_STATUS, &status))
		dev_err(&usb_intf->dev, "FLP status: state=%u status=%u\n",
			status.state, status.status);
}

static int
iwl_usb_flp_send_ram_code(struct usb_interface *usb_intf,
			  u8 *ram_code, u32 ram_code_size)
{
	struct usb_device *udev = interface_to_usbdev(usb_intf);
	struct iwl_flp_download_start_cmd cmd = {
		.image_size = cpu_to_le32(ram_code_size),
	};
	int actual_len;
	int ret;

	/* the len argument of usb_bulk_msg is an int, make sure we fit */
	if (WARN_ON(ram_code_size > INT_MAX))
		return -EINVAL;

	dev_info(&usb_intf->dev, "downloading %u code bytes\n",
		 ram_code_size);

	ret = iwl_usb_flp_cmd_with_payload(usb_intf, FLP_DOWNLOAD_START, &cmd);
	if (ret)
		return ret;

	/* Stream the entire image over EP1 OUT bulk */
	ret = usb_bulk_msg(udev, usb_sndbulkpipe(udev, 1),
			   ram_code, ram_code_size,
			   &actual_len, USB_FLP_TIMEOUT);
	if (ret) {
		dev_err(&usb_intf->dev,
			"bulk OUT transfer failed: %d\n", ret);
		return ret;
	}

	if (actual_len != ram_code_size) {
		dev_err(&usb_intf->dev,
			"bulk OUT short transfer: %d/%u\n",
			actual_len, ram_code_size);
		return -EIO;
	}

	return 0;
}

static int iwl_usb_parse_utm_fw_tlv(struct usb_interface *usb_intf,
				    const u8 *data, size_t len,
				    u32 *tlv_crc,
				    u8 **code, u32 *code_size)
{
	const struct iwl_utm_img_hdr *img_hdr;
	struct device *dev = &usb_intf->dev;
	const struct iwl_utm_tlv_hdr *tlv;
	u32 type, tlv_len, exp_code_size;
	u32 code_buf_offset = 0;
	const u8 *end;
	u8 *code_buf;

	/* First we have the magic barker */
	if (len < UTM_TLV_BARKER_SIZE ||
	    memcmp(data, UTM_TLV_BARKER_MAGIC, UTM_TLV_BARKER_SIZE)) {
		dev_err(dev, "invalid TLV barker magic\n");
		return -EINVAL;
	}

	data += UTM_TLV_BARKER_SIZE;
	len -= UTM_TLV_BARKER_SIZE;

	/* Then the image header TLV */
	if (len < sizeof(*tlv) + sizeof(*img_hdr)) {
		dev_err(dev, "FW too small for image header\n");
		return -EINVAL;
	}

	tlv = (const void *)data;
	type = le32_to_cpu(tlv->type);
	tlv_len = le32_to_cpu(tlv->length);

	if (type != UTM_TLV_IMG_HEADER || tlv_len != sizeof(*img_hdr)) {
		dev_err(dev, "first TLV not IMG_HEADER (type=0x%x len=%u)\n",
			type, tlv_len);
		return -EINVAL;
	}

	img_hdr = (const void *)(data + sizeof(*tlv));
	*tlv_crc = le32_to_cpu(img_hdr->crc32);
	exp_code_size = le32_to_cpu(img_hdr->code_size);

	end = data + len;
	data += sizeof(*tlv) + tlv_len;
	if (data > end) {
		dev_err(dev, "image header overflows FW\n");
		return -EINVAL;
	}

	dev_info(dev,
		 "TLV image: entry=0x%08x, %u segments, %u bytes, CRC32=0x%08x\n",
		 le32_to_cpu(img_hdr->entry_point),
		 le32_to_cpu(img_hdr->num_segments),
		 exp_code_size, *tlv_crc);

	if (!exp_code_size || exp_code_size > len) {
		dev_err(dev, "invalid code_size %u\n", exp_code_size);
		return -EINVAL;
	}

	code_buf = kmalloc(exp_code_size, GFP_KERNEL);
	if (!code_buf)
		return -ENOMEM;

	while (data + sizeof(*tlv) <= end) {
		const u8 *val;

		tlv = (const void *)data;
		type = le32_to_cpu(tlv->type);
		tlv_len = le32_to_cpu(tlv->length);
		val = data + sizeof(*tlv);

		if (tlv_len > (size_t)(end - val)) {
			dev_err(dev, "TLV 0x%x len %u overflows FW\n", type,
				tlv_len);
			goto err_free;
		}

		switch (type) {
		case UTM_TLV_MEM_SEGMENT: {
			u32 seg_size;

			if (tlv_len < 4)
				goto invalid_tlv_len;

			seg_size = tlv_len - 4;

			dev_info(dev, "segment addr: 0x%08x (%u bytes)\n",
				 le32_to_cpup((const __le32 *)val), seg_size);

			if (code_buf_offset + seg_size > exp_code_size) {
				dev_err(dev, "segment data exceeds code_size\n");
				goto err_free;
			}

			memcpy(code_buf + code_buf_offset, val + 4, seg_size);
			code_buf_offset += seg_size;
			break;
		}
		case UTM_TLV_SW_VERSION:
			if (tlv_len < 8)
				goto invalid_tlv_len;
			dev_info(dev, "UTM FW version: %u.%u\n",
				 le32_to_cpup((const __le32 *)val),
				 le32_to_cpup((const __le32 *)(val + 4)));
			break;
		case UTM_TLV_HW_TYPE:
			if (tlv_len < 4)
				goto invalid_tlv_len;
			dev_info(dev, "UTM HW type: 0x%02x\n",
				 le32_to_cpup((const __le32 *)val));
			break;
		case UTM_TLV_GIT_SHA1:
			if (tlv_len < 4)
				goto invalid_tlv_len;
			dev_info(dev, "UTM git SHA1: %08x\n",
				 le32_to_cpup((const __le32 *)val));
			break;
		case UTM_TLV_BUILD_TAG:
			if (!tlv_len)
				goto invalid_tlv_len;
			dev_info(dev, "UTM build: %.*s\n",
				 min_t(u32, tlv_len, 64), val);
			break;
		default:
			dev_info(dev, "Unknown UTM TLV %u\n", type);
			break;
		}

		data = val + ALIGN(tlv_len, 4);
	}

	if (code_buf_offset != exp_code_size) {
		dev_err(dev, "segment data %u bytes != code_size %u\n",
			code_buf_offset, exp_code_size);
		goto err_free;
	}

	*code = code_buf;
	*code_size = code_buf_offset;
	return 0;

invalid_tlv_len:
	dev_err(dev, "TLV 0x%x has invalid size: %u\n", type, tlv_len);
err_free:
	kfree(code_buf);
	return -EINVAL;
}

static void iwl_flp_download_and_boot(struct usb_interface *usb_intf,
				      const struct firmware *utm_fw_raw)
{
	struct iwl_flp_verify_resp dev_crc;
	u8 *ram_code __free(kfree) = NULL;
	u32 ram_code_size, tlv_crc;
	int ret;

	ret = iwl_usb_parse_utm_fw_tlv(usb_intf, utm_fw_raw->data,
				       utm_fw_raw->size, &tlv_crc,
				       &ram_code, &ram_code_size);
	if (ret)
		return;

	ret = iwl_usb_flp_send_ram_code(usb_intf, ram_code, ram_code_size);
	if (ret)
		goto dump_status;

	ret = iwl_usb_flp_cmd_with_resp(usb_intf, FLP_VERIFY, &dev_crc);
	if (ret)
		goto dump_status;

	if (le32_to_cpu(dev_crc.crc) != tlv_crc) {
		dev_err(&usb_intf->dev, "CRC mismatch: dev=0x%08x tlv=0x%08x\n",
			le32_to_cpu(dev_crc.crc), tlv_crc);
		iwl_usb_flp_cmd(usb_intf, FLP_RESET);
		return;
	}

	dev_info(&usb_intf->dev, "device CRC verified: 0x%08x\n", tlv_crc);

	ret = iwl_usb_flp_cmd(usb_intf, FLP_BOOT);
	if (ret)
		goto dump_status;

	dev_info(&usb_intf->dev,
		 "Boot completed - resetting the device, will re-enumerate as a WiFi device\n");
	return;

dump_status:
	iwl_usb_flp_dump_status(usb_intf);
}

int iwl_flp_probe(struct usb_interface *usb_intf)
{
	struct iwl_flp_get_version_resp version;
	const struct firmware *utm_fw_raw;
	char buf[64];
	int ret;

	ret = iwl_usb_flp_cmd_with_resp(usb_intf, FLP_GET_VERSION, &version);
	if (ret) {
		dev_err(&usb_intf->dev, "Failed to get version: %d\n", ret);
		iwl_usb_flp_dump_status(usb_intf);
		return ret;
	}

	dev_info(&usb_intf->dev,
		 "get version - hw_type:%d, hw_step:%d, ver_maj:%d, ver_min:%d, prot_ver:%d, caps:0x%x\n",
		 version.hw_type, version.hw_step, version.ver_major,
		 version.ver_minor, version.protocol_version,
		 version.capabilities);

	if (version.protocol_version != 5) {
		dev_err(&usb_intf->dev,
			"unsupported protocol version %d\n",
			version.protocol_version);
		return -EOPNOTSUPP;
	}

	scnprintf(buf, sizeof(buf), "iwl-utm-fw-hw-%d-step-%d.bin",
		  version.hw_type, version.hw_step);

	ret = request_firmware(&utm_fw_raw, buf, &usb_intf->dev);
	if (ret) {
		dev_err(&usb_intf->dev, "failed to load %s: %d\n", buf, ret);
		return ret;
	}

	iwl_flp_download_and_boot(usb_intf, utm_fw_raw);
	release_firmware(utm_fw_raw);

	return 0;
}
