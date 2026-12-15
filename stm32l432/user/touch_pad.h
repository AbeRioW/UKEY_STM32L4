/***************************** (C) COPYRIGHT ************************************
* File Name          : touch_pad.h
* Author             : 星光嵌入式
* Version            : V1.0
* Date               : 10/15/2017
* Description        : 电容触摸按键驱动
* Note               : 版权所有  严禁盗版
********************************************************************************
* 实验平台:星光猛龙STM32F103ZET6开发板 
* 淘宝店铺: https://shop148702745.taobao.com/
* 技术论坛: www.feifanembed.com
* QQ群:542830257
********************************************************************************/
#ifndef __TOUCHPAD_H_
#define __TOUCHPAD_H_
#include "stm32l4xx_hal.h"


/* Definition for TIMx clock resources */
#define TIMx                           TIM1
#define TIMx_CLK_ENABLE()              __HAL_RCC_TIM1_CLK_ENABLE()

/* Definition for TIMx Pins */
#define TIMx_CHANNEL_GPIO_PORT()       __HAL_RCC_GPIOA_CLK_ENABLE()
#define TIMx_GPIO_PORT                 GPIOA
#define TIMx_GPIO_PIN_CHANNEL2         GPIO_PIN_9
#define TIMx_GPIO_AF_TIMx              GPIO_AF1_TIM1

/* Definition for TIMx's NVIC */
#define TIMx_IRQn                      TIM1_CC_IRQn
#define TIMx_IRQHandler                TIM1_CC_IRQHandler

#define TOUCHPAD_ARR_MAX_VAL  0xFFFF		//最大的ARR值(TIM5是16位定时器)	

#define TOUCHPAD_GATE_VAL 	80

//定义定时器预分频，定时器实际时钟频率为：72MHz/（TOUCHPAD_TIMx_PRESCALER+1）
#define TOUCHPAD_TIM_PRESCALER              6 //1.5MHz
/*******************************************************************************
* Function Name  : TouchPad_Init
* Description    : 初始化触摸按键,获得空载的时候触摸按键的取值
* Input          : None
* Output         : None
* Return         : 0,初始化成功;1,初始化失败
* Note			 : None
*******************************************************************************/
uint8_t TouchPad_Init(void);

/*******************************************************************************
* Function Name  : TouchPad_Scan
* Description    : 扫描触摸按键
* Input          : mode:0,不支持连续触发(按下一次必须松开才能按下一次);
				        1,支持连续触发(可以一直按下)
* Output         : None
* Return         : 0,没有按下;1,有按下;	
* Note			 : None
*******************************************************************************/
uint8_t TouchPad_Scan();


void HAL_TIM_IC_MspInit(TIM_HandleTypeDef *htim);

#endif
