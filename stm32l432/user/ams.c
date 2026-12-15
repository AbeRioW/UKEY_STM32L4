#include <string.h>
#include "stm32l4xx_ll_spi.h"
#include "ams.h"
#include "log.h"
#include "device.h"
#include "nfc.h"

static void flush_rx(void)
{
    while(LL_SPI_IsActiveFlag_RXNE(SPI1) != 0)
    {
        LL_SPI_ReceiveData8(SPI1);
    }
}

static void wait_for_tx(void)
{
    while(LL_SPI_GetTxFIFOLevel(SPI1) != LL_SPI_TX_FIFO_EMPTY)
        ;
}


static void wait_for_rx(void)
{
    while(LL_SPI_IsActiveFlag_RXNE(SPI1) == 0)
        ;
}

static uint8_t send_recv(uint8_t b)
{
    wait_for_tx();
    LL_SPI_TransmitData8(SPI1, b);
    wait_for_rx();
    b  = LL_SPI_ReceiveData8(SPI1);
    return b;
}

void ams_write_reg(uint8_t addr, uint8_t tx)
{
    send_recv(0x00| addr);
    send_recv(tx);

    UNSELECT();
    SELECT();
}

uint8_t ams_read_reg(uint8_t addr)
{
    send_recv(0x20| (addr & 0x1f));
    uint8_t data = send_recv(0);
    UNSELECT();
    SELECT();
    return data;
}

// data must be 14 bytes long
void read_reg_block(AMS_DEVICE * dev)
{
	int i;
	uint8_t mode = 0x20 | (4 );
    flush_rx();

	send_recv(mode);
	for (i = 0x04; i < 0x0d; i++)
	{
		dev->buf[i] = send_recv(0);
	}

    UNSELECT();
    SELECT();
}

void ams_read_buffer(uint8_t * data, int len)
{
    send_recv(0xa0);
    while(len--)
    {
        *data++ = send_recv(0x00);
    }

    UNSELECT();
    SELECT();
}

void ams_write_buffer(uint8_t * data, int len)
{
    send_recv(0x80);
    while(len--)
    {
        send_recv(*data++);
    }

    UNSELECT();
    SELECT();
}

// data must be 4 bytes
void ams_read_eeprom_block(uint8_t block, uint8_t * data)
{
    send_recv(0x7f);
    send_recv(block << 1);

    data[0] = send_recv(0);
    data[1] = send_recv(0);
    data[2] = send_recv(0);
    data[3] = send_recv(0);

    UNSELECT();
    SELECT();
}

// data must be 4 bytes
void ams_write_eeprom_block(uint8_t block, uint8_t * data)
{
    send_recv(0x40);
    send_recv(block << 1);

    send_recv(data[0]);
    send_recv(data[1]);
    send_recv(data[2]);
    send_recv(data[3]);

    UNSELECT();
    SELECT();
}

void ams_write_command(uint8_t cmd)
{
	send_recv(0xc0 | cmd);
  UNSELECT();
	SELECT();
}

int ams_init(void)
{
    LL_GPIO_SetPinMode(UKEY_AMS_CS_PORT,UKEY_AMS_CS_PIN,LL_GPIO_MODE_OUTPUT);
    LL_GPIO_SetOutputPin(UKEY_AMS_CS_PORT,UKEY_AMS_CS_PIN);

    LL_SPI_SetClockPolarity(SPI1,LL_SPI_POLARITY_LOW);
    LL_SPI_SetClockPhase(SPI1,LL_SPI_PHASE_2EDGE);
    LL_SPI_SetRxFIFOThreshold(SPI1,LL_SPI_RX_FIFO_TH_QUARTER);
    LL_SPI_Enable(SPI1);

    SELECT();
    delay(1);

    uint8_t productType = ams_read_reg(AMS_REG_PRODUCT_TYPE);
    if (productType == 0x14)
    {
        return 1;
    }
    return 0;
}

void ams_configure(void)
{
  // Should not be used during passive operation.
  uint8_t block[4];

	// check connection
	uint8_t productType = ams_read_reg(AMS_REG_PRODUCT_TYPE);
	if (productType != 0x14)
	{
		return;
	}

	ams_read_eeprom_block(AMS_CONFIG_UID_ADDR, block);
	ams_read_eeprom_block(AMS_CONFIG_BLOCK0_ADDR, block);

	uint8_t sense1 = 0x44;
	uint8_t sense2 = 0x00;
	uint8_t selr   = 0x20;    // SAK

	if(block[0] != sense1 || block[1] != sense2 || block[2] != selr)
	{
			block[0] = sense1;
			block[1] = sense2;
			block[2] = selr;
			block[3] = 0x00;

			ams_write_eeprom_block(AMS_CONFIG_BLOCK0_ADDR, block);
		
			UNSELECT();
			delay(10);
			SELECT();
			delay(10);

			ams_read_eeprom_block(AMS_CONFIG_BLOCK0_ADDR, block);
	}

	ams_read_eeprom_block(AMS_CONFIG_BLOCK1_ADDR, block);

	uint8_t ic_cfg1 = custom_desig_config.nfc_config.impedance|custom_desig_config.nfc_config.voltage;//AMS_CFG1_OUTPUT_RESISTANCE_25 | AMS_CFG1_VOLTAGE_LEVEL_3V5;
	uint8_t ic_cfg2 = AMS_CFG2_TUN_MOD;

	if (block[0] != ic_cfg1 || block[1] != ic_cfg2)
	{
			ams_write_reg(AMS_REG_IC_CONF1,ic_cfg1);
			ams_write_reg(AMS_REG_IC_CONF2,ic_cfg2);

			// set IC_CFG1
			block[0] = ic_cfg1;

			// set IC_CFG2
			block[1] = ic_cfg2;

			// mask interrupt bits
			block[2] = 0x80;
			block[3] = 0;

			ams_write_eeprom_block(AMS_CONFIG_BLOCK1_ADDR, block);

			UNSELECT();
			delay(10);
			SELECT();
			delay(10);

			ams_read_eeprom_block(0x7F, block);
	}
}
