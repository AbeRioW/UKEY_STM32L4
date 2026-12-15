#ifndef _MEMORY_LAYOUT_H_
#define _MEMORY_LAYOUT_H_

#define PAGE_SIZE		2048
#define PAGES			64


#define	COUNTER2_PAGE	(PAGES - 4)
#define	COUNTER1_PAGE	(PAGES - 3)

// State of FIDO2 application
#define	STATE2_PAGE		      (PAGES - 2)
#define	STATE1_PAGE		      (PAGES - 1)

#define	STATE1_PAGE_ADDR		(0x08000000 + ((STATE1_PAGE)*PAGE_SIZE)) 
#define	STATE2_PAGE_ADDR		(0x08000000 + ((STATE2_PAGE)*PAGE_SIZE)) 

// Storage of FIDO2 resident keys
#define RK_NUM_PAGES    10
#define RK_START_PAGE   (PAGES - 14)
#define RK_END_PAGE     (PAGES - 14 + RK_NUM_PAGES)     // not included

// Start of application code
#ifndef APPLICATION_START_PAGE
#define APPLICATION_START_PAGE	(0)
#endif
#define APPLICATION_START_ADDR	(0x08000000 + ((APPLICATION_START_PAGE)*PAGE_SIZE))

// where attestation key is located
#define ATTESTATION_PAGE        (PAGES - 15)
#define ATTESTATION_PAGE_ADDR   (0x08000000 + ATTESTATION_PAGE*PAGE_SIZE)


#define RP_PAGE        (PAGES - 16)
#define RP_PAGE_ADDR   (0x08000000 + RP_PAGE*PAGE_SIZE)

#define COMPANY_NUM_PAGES     10
#define COMPANY_START_PAGE   (PAGES - 26)
#define COMPANY_START_ADDR   (0x08000000 + ((COMPANY_START_PAGE)*PAGE_SIZE))

#define COMPANY_END_PAGE     (PAGES - 26 + COMPANY_NUM_PAGES)     // not included
#define COMPANY_END_ADDR   	 (0x08000000 + ((COMPANY_END_PAGE)*PAGE_SIZE))

#define CUSTOM_CONFIG_PAGE   	(PAGES - 27)
#define CUSTOM_CONFIG_ADDR   	(0x08000000 + ((CUSTOM_CONFIG_PAGE)*PAGE_SIZE))

// End of application code.  Leave some extra room for future data storage.
// NOT included in application
#define APPLICATION_END_PAGE	((PAGES - 29))
#define APPLICATION_END_ADDR	(0x08000000 + ((APPLICATION_END_PAGE)*PAGE_SIZE))

#define LAST_ADDR       (APPLICATION_END_ADDR-2048)
#define LAST_PAGE       (APPLICATION_END_PAGE-1)

struct flash_memory_st{  
  uint8_t application[(APPLICATION_END_PAGE-APPLICATION_START_PAGE)*2*1024];
  uint8_t user_data[29*2*1024];
} __attribute__((packed));

typedef struct flash_memory_st flash_memory_st;

#include <assert.h>
static_assert(sizeof(flash_memory_st) == 128*1024, "Data structure doesn't match flash size");

#define ATTESTATION_CONFIGURED_TAG      0xaa551e79

struct flash_attestation_page{
  uint8_t attestation_key[32];
  // DWORD padded.
  uint64_t device_settings;
  uint64_t attestation_cert_size;
  uint8_t attestation_cert[2048 - 32 - 8 - 8];
} __attribute__((packed));

typedef struct flash_attestation_page flash_attestation_page;

static_assert(sizeof(flash_attestation_page) == 2048, "Data structure doesn't match flash size");


#endif
