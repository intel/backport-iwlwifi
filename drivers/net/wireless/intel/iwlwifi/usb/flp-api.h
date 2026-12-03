// SPDX-License-Identifier: GPL-2.0 OR BSD-3-Clause
/*
 * Copyright (C) 2026 Intel Corporation
 */

#ifndef __iwl_usb_flp_api_h__
#define __iwl_usb_flp_api_h__

/* UTM TLV binary format — barker + typed TLVs */
#define UTM_TLV_BARKER_MAGIC    "*WESTOPFORNOONE*"
#define UTM_TLV_BARKER_SIZE     16

enum iwl_utm_tlv_type {
	UTM_TLV_IMG_HEADER  = 0x11,
	UTM_TLV_SW_VERSION  = 0x24,
	UTM_TLV_GIT_SHA1    = 0x32,
	UTM_TLV_BUILD_TAG   = 0x33,
	UTM_TLV_MEM_SEGMENT = 0x37,
	UTM_TLV_HW_TYPE     = 0x3A,
};

struct iwl_utm_tlv_hdr {
	__le32 type;
	__le32 length;
} __packed;

struct iwl_utm_img_hdr {
	__le32 entry_point;
	__le32 num_segments;
	__le32 code_size;
	__le32 crc32;
} __packed;

/**
 * struct iwl_flp_get_version_resp: layout of %FLP_GET_VERSION
 * @hw_type: hardware type
 * @hw_step: hardware step
 * @ver_major: ROM firmware major version
 * @ver_minor: ROM firmware minor version
 * @protocol_version: protocol version
 * @capabilities: capabilities of the ROM
 * @reserved: padding
 */
struct iwl_flp_get_version_resp {
	u8 hw_type;
	u8 hw_step;
	u8 ver_major;
	u8 ver_minor;
	u8 protocol_version;
	u8 capabilities;
	u8 reserved[2];
} __packed; /* FLP_VERSION_RESP_S */

/**
 * enum iwl_flp_state: state of the ROM firmware
 * @FLP_STATE_IDLE_READY: ready to receive firmware
 * @FLP_STATE_RECEIVING: receiving firmware chunks
 * @FLP_STATE_VERIFYING: CRC32 verification in progress
 * @FLP_STATE_VERIFIED: verification passed, ready to boot
 * @FLP_STATE_BOOTING: boot sequence initiated
 * @FLP_STATE_ERROR: error occurred (check status code)
 * @FLP_STATE_RESETTING: soft reset + re-enumerate pending
 */
enum iwl_flp_state {
	FLP_STATE_IDLE_READY = 0,
	FLP_STATE_RECEIVING  = 1,
	FLP_STATE_VERIFYING  = 2,
	FLP_STATE_VERIFIED   = 3,
	FLP_STATE_BOOTING    = 4,
	FLP_STATE_ERROR      = 5,
	FLP_STATE_RESETTING  = 6,
}; /* FLP_STATE_E */

/**
 * enum iwl_flp_status: error status
 * @FLP_STATUS_OK: no error
 * @FLP_STATUS_ERR_SIZE: size mismatch or overflow
 * @FLP_STATUS_ERR_ADDR: invalid target address
 * @FLP_STATUS_ERR_VERIFY: CRC32 verification failed
 * @FLP_STATUS_ERR_STATE: command not valid in current state
 */
enum iwl_flp_status {
	FLP_STATUS_OK		= 0,
	FLP_STATUS_ERR_SIZE	= 1,
	FLP_STATUS_ERR_ADDR	= 2,
	FLP_STATUS_ERR_VERIFY	= 3,
	FLP_STATUS_ERR_STATE	= 4,
};

/**
 * struct iwl_flp_get_status_resp: layout of %FLP_GET_STATUS
 * @state: see &enum iwl_flp_state
 * @status: see &enum iwl_flp_status
 * @reserved: padding
 */
struct iwl_flp_get_status_resp {
	u8 state;
	u8 status;
	u8 reserved[2];
} __packed; /* FLP_STATUS_RESP_S */

/**
 * struct iwl_flp_verify_resp: layout of %FLP_VERIFY
 * @crc: the CRC32 computed by the ROM
 */
struct iwl_flp_verify_resp {
	__le32 crc;
} __packed; /* FLP_VERIFY_RESP_S */

/**
 * struct iwl_flp_download_start_cmd: layout of %FLP_DOWNLOAD_START
 * @image_size: total size of the RAM code image in bytes
 */
struct iwl_flp_download_start_cmd {
	__le32 image_size;
} __packed; /* FLP_DOWNLOAD_START_PARAMS_S */

/**
 * enum iwl_flp_commands: the FLP command opcodes
 * @FLP_GET_VERSION: IN command that returns &struct iwl_flp_get_version_resp
 * @FLP_GET_STATUS: IN command that returns &struct iwl_flp_get_status_resp
 * @FLP_DOWNLOAD_START: OUT command with &struct iwl_flp_download_start_cmd
 * @FLP_VERIFY: IN command that returns CRC32 (&struct iwl_flp_verify_resp)
 * @FLP_BOOT: OUT empty command to start the boot process
 * @FLP_RESET: OUT empty command to reset the FLP state on the device
 * @FLP_READ_DATA: IN command to read data from the RAM (debug only)
 * @FLP_READ_REGS: IN command to read UTM registers (debug only)
 */
enum iwl_flp_commands {
	FLP_GET_VERSION		= 0x01,
	FLP_GET_STATUS		= 0x02,
	FLP_DOWNLOAD_START	= 0x03,
	FLP_VERIFY		= 0x05,
	FLP_BOOT		= 0x06,
	FLP_RESET		= 0x07,
	FLP_READ_DATA		= 0x11,
	FLP_READ_REGS		= 0x20,
};

/**
 * struct iwl_flp_cmd_hdr - FLP command header
 * @opcode: see &enum iwl_flp_commands
 * @reserved: must be 0
 * @len: number of payload bytes following this header.
 */
struct iwl_flp_cmd_hdr {
	u8 opcode;
	u8 reserved;
	__le16 len;
} __packed; /* FLP_CMD_HDR_S */

/**
 * struct iwl_flp_cmd_resp_hdr: FLP response header
 * @opcode: echo of the request opcode
 * @status: see &enum iwl_flp_status
 * @len: number of payload bytes following this header
 */
struct iwl_flp_cmd_resp_hdr {
	u8 opcode;
	u8 status;
	__le16 len;
} __packed; /* FLP_CMD_RESP_HDR_S */

/**
 * struct iwl_flp_read_params: payload of %FLP_READ_DATA / %FLP_READ_REGS
 * @addr: first byte (%FLP_READ_DATA) or register (%FLP_READ_REGS) to read
 * @len: number of bytes to read back
 * @reserved: must be 0
 */
struct iwl_flp_read_params {
	__le32 addr;
	__le16 len;
	__le16 reserved;
} __packed; /* FLP_READ_PARAMS_S */

#endif /* __iwl_usb_flp_api_h__ */
