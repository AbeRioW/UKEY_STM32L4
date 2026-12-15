#include <stdint.h>
#include "stm32l4xx_ll_gpio.h"
#include "led.h"

void led_rgb(uint8_t hex)
{
	LL_GPIO_SetPinMode(GPIOA,LL_GPIO_PIN_10,LL_GPIO_MODE_OUTPUT);
	if(hex)
	{
		LL_GPIO_ResetOutputPin(GPIOA,LL_GPIO_PIN_10);
	}
	else
	{
		LL_GPIO_SetOutputPin(GPIOA,LL_GPIO_PIN_10);
	}
}

