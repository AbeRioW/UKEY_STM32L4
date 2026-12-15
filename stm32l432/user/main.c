#include "device.h"
#include "memory_layout.h"
#include "ams.h"
#include "usbd_desc.h"
#include APP_CONFIG

CUSTOM_DESIGN_INIT custom_desig_config =
{
	ATTESTATION_CONFIGURED_TAG,
	AMS_CFG1_VOLTAGE_LEVEL_3V5,
	AMS_CFG1_OUTPUT_RESISTANCE_25,
	USBD_VID,                
  USBD_PID ,                
  USBD_MANUFACTURER_STRING, 
  USBD_PRODUCT_FS_STRING, 
}; 

//uint8_t test_config[106] =
//{
//	0xaa,0x55,0x1e,0x79,
//	0x40,
//	0x03,
//	0x70,0x10,
//	0x65,0x56,
//	'1','2','3','4','5','6','7','8',
//	0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
//	0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
//	0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
//	0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
//	0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
//	
//	'9','a','b','c','d','e','f','0',
//	0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
//	0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
//	0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
//	0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
//	0x00,0x00,0x00,0x00,0x00,0x00,0x00,0x00,
//	

//};

void custom_config_data(void)
{
	uint32_t custom_settings = ((CUSTOM_DESIGN_INIT *)CUSTOM_CONFIG_ADDR)->custom_settings;
	
//	memmove(&custom_desig_config, test_config, sizeof(CUSTOM_DESIGN_INIT));
	if(custom_settings != ATTESTATION_CONFIGURED_TAG)
	{
		flash_erase_page(CUSTOM_CONFIG_PAGE);
		flash_write(CUSTOM_CONFIG_ADDR,&custom_desig_config,sizeof(CUSTOM_DESIGN_INIT));
	}
	else
	{
		memmove(&custom_desig_config, (uint8_t*)(CUSTOM_CONFIG_ADDR), sizeof(CUSTOM_DESIGN_INIT));
		USBD_DeviceDesc[8] = LOBYTE(custom_desig_config.usb_config.usb_vid); /* idVendor */
		USBD_DeviceDesc[9] = HIBYTE(custom_desig_config.usb_config.usb_vid); /* idVendor */
		USBD_DeviceDesc[10] = LOBYTE(custom_desig_config.usb_config.usb_pid); /* idProduct */
		USBD_DeviceDesc[11] = HIBYTE(custom_desig_config.usb_config.usb_pid); /* idProduct */
	}
}


int main()
{
	uint8_t hidmsg[64];
	
#ifdef APP_TO_DFU_MODE
	uint8_t data_1[4]="\xff\xff\xff\xff";	
	if((*((uint32_t *)LAST_ADDR))==0x0)
	{
		flash_erase_page(LAST_PAGE);
		flash_write(LAST_ADDR, data_1,4);		
		boot_st_bootloader();
	}
#endif
	
	
	custom_config_data();

	device_init();
	
	memset(hidmsg,0,sizeof(hidmsg));
	
	device_power_up_hint();
	
	while(1)
	{
			
			heartbeat();
					
			device_manage();

			if (usbhid_recv(hidmsg) > 0)
			{
					ctaphid_handle_packet(hidmsg,DISABLE_VENDOR_COMMAND);
					memset(hidmsg, 0, sizeof(hidmsg));
			}

			ctaphid_check_timeouts();
			
			
			if (usbhid_vendor_recv(hidmsg) > 0)
			{
				ctaphid_handle_packet(hidmsg,ENABLE_VENDOR_COMMAND);
				memset(hidmsg, 0, sizeof(hidmsg));
			}
			
	}
	return 0;
}
