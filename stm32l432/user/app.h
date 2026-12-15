#ifndef _APP_H_
#define _APP_H_
#include <stdint.h>
#include "version.h"

#define UKEY


#ifndef DEBUG_LEVEL
// Enable the CDC ACM USB interface & debug logs (DEBUG_LEVEL > 0)
#define DEBUG_LEVEL     0
#endif


#define BOOT_TO_DFU         0

#define APP_TO_DFU_MODE

#define ENABLE_U2F


void printing_init();
void hw_init(int lf);
int ukey_is_locked();

#define DEVICE_POWER_UP_HINT	 0x80000000
#define LED_WINK_VALUE				 0x80000000
#define USER_WAITING_CONFIRM	 0x80000000



#define UKEY_AMS_CS_PORT        GPIOB
#define UKEY_AMS_CS_PIN         LL_GPIO_PIN_0


#define SKIP_BUTTON_CHECK_WITH_DELAY        0
#define SKIP_BUTTON_CHECK_FAST              0




typedef struct
{
	uint8_t voltage;
	uint8_t impedance;

}NFC_CONFIG_INIT;

typedef struct
{
	uint16_t usb_vid;
	uint16_t usb_pid;
	int8_t   usb_manufacturer_str[48];
	int8_t   usb_product_str[48]; 	
}USBD_CONFIG_INIT;


typedef struct
{
	uint32_t custom_settings;
	NFC_CONFIG_INIT nfc_config;
	USBD_CONFIG_INIT usb_config;
}CUSTOM_DESIGN_INIT;


extern CUSTOM_DESIGN_INIT custom_desig_config;

#endif
