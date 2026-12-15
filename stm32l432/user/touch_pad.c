/***************************** (C) COPYRIGHT ************************************
* File Name          : touch_pad.c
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
#include "touch_pad.h"
#include "stm32l4xx_ll_gpio.h"
#include "stm32l4xx_ll_bus.h"
TIM_HandleTypeDef    TimHandle;
/* Timer Input Capture Configuration Structure declaration */
TIM_IC_InitTypeDef     sICConfig;
__IO  uint16_t tpad_default_val = 0;     //空载的时候(没有手按下),计数器需要的时间

void HAL_TIM_IC_MspInit(TIM_HandleTypeDef *htim)
{
   LL_GPIO_InitTypeDef GPIO_InitStruct;
 
  /*##-1- Enable peripherals and GPIO Clocks #################################*/
  /* TIMx Peripheral clock enable */
  LL_APB2_GRP1_EnableClock(LL_APB2_GRP1_PERIPH_TIM1);
  
  /* Enable GPIO channels Clock */
  LL_AHB2_GRP1_EnableClock(LL_AHB2_GRP1_PERIPH_GPIOA);
    GPIO_InitStruct.Pin = LL_GPIO_PIN_9;
    GPIO_InitStruct.Mode = LL_GPIO_MODE_ALTERNATE;
    GPIO_InitStruct.Speed = LL_GPIO_SPEED_FREQ_VERY_HIGH;
    GPIO_InitStruct.OutputType = LL_GPIO_OUTPUT_PUSHPULL;
    GPIO_InitStruct.Pull = LL_GPIO_PULL_UP;  
    GPIO_InitStruct.Alternate = LL_GPIO_AF_1;
    LL_GPIO_Init(GPIOA, &GPIO_InitStruct);
}

/*******************************************************************************
* Function Name  : TouchPad_TimxInit
* Description    : 电容按键定时器初始化
* Input          : psc:分频系数,越小,灵敏度越高
* Output         : None
* Return         : None
* Note			 : None
*******************************************************************************/
void TouchPad_TimxInit()
{	
	  /* Set TIMx instance */
  TimHandle.Instance = TIMx;

  /* Initialize TIMx peripheral as follows:
       + Period = 0xFFFF
       + Prescaler = 0
       + ClockDivision = 0
       + Counter direction = Up
  */
  TimHandle.Init.Period            = 0xFFFF;
  TimHandle.Init.Prescaler         = 0;
  TimHandle.Init.ClockDivision     = 0;
  TimHandle.Init.CounterMode       = TIM_COUNTERMODE_UP;
  TimHandle.Init.RepetitionCounter = 0;
  if(HAL_TIM_IC_Init(&TimHandle) != HAL_OK)
  {
    /* Initialization Error */
//    Error_Handler();
  }

  /*##-2- Configure the Input Capture channel ################################*/ 
  /* Configure the Input Capture of channel 2 */
  sICConfig.ICPolarity  = TIM_ICPOLARITY_RISING;
  sICConfig.ICSelection = TIM_ICSELECTION_DIRECTTI;
  sICConfig.ICPrescaler = TIM_ICPSC_DIV1;
  sICConfig.ICFilter    = 0;
  if(HAL_TIM_IC_ConfigChannel(&TimHandle, &sICConfig, TIM_CHANNEL_2) != HAL_OK)
  {
    /* Configuration Error */
//    Error_Handler();
  }
  
  /*##-3- Start the Input Capture in interrupt mode ##########################*/
  if(HAL_TIM_IC_Start_IT(&TimHandle, TIM_CHANNEL_2) != HAL_OK)
  {
    /* Starting Error */
//    Error_Handler();
  }
}

/*******************************************************************************
* Function Name  : TouchPad_Reset
* Description    : 电容按键复位,为电容按键放电
* Input          : None
* Output         : None
* Return         : None
* Note			 : None
*******************************************************************************/
void TouchPad_Reset(void)
{
	LL_GPIO_InitTypeDef GPIO_InitStruct;
	LL_AHB2_GRP1_EnableClock(LL_AHB2_GRP1_PERIPH_GPIOA);
	GPIO_InitStruct.Pin = LL_GPIO_PIN_9;
	GPIO_InitStruct.Mode = LL_GPIO_MODE_OUTPUT;
	GPIO_InitStruct.Speed = LL_GPIO_SPEED_FREQ_VERY_HIGH;
	GPIO_InitStruct.OutputType = LL_GPIO_OUTPUT_PUSHPULL;
	GPIO_InitStruct.Pull = LL_GPIO_PULL_DOWN;
	LL_GPIO_Init(GPIOA, &GPIO_InitStruct);
	LL_GPIO_ResetOutputPin(GPIOA,LL_GPIO_PIN_9);
	
	delay(2);

	__HAL_TIM_SET_COUNTER(&TimHandle,0); // 清零定时器计数  
	__HAL_TIM_CLEAR_FLAG(&TimHandle, TIM_FLAG_UPDATE|TIM_FLAG_CC2);//清除中断标志

	//重新配置为输入
	GPIO_InitStruct.Mode = LL_GPIO_MODE_ALTERNATE;
	GPIO_InitStruct.Pull = LL_GPIO_PULL_NO;
	GPIO_InitStruct.Alternate = LL_GPIO_AF_1;
	LL_GPIO_Init(GPIOA, &GPIO_InitStruct);
	HAL_TIM_IC_Start(&TimHandle,TIM_CHANNEL_2);  
}

/*******************************************************************************
* Function Name  : TouchPad_Get_Val
* Description    : 得到定时器捕获值,如果超时,则直接返回定时器的计数值
* Input          : None
* Output         : None
* Return         : None
* Note			 : None
*******************************************************************************/
uint16_t TouchPad_Get_Val(void)
{
	uint16_t count;
	
	TouchPad_Reset();
	while(__HAL_TIM_GET_FLAG(&TimHandle,TIM_FLAG_CC2)==RESET)
	{    
		count=__HAL_TIM_GET_COUNTER(&TimHandle);
		if(count>(TOUCHPAD_ARR_MAX_VAL - 500))
			return count;					//超时了,直接返回CNT的值
	}
	return HAL_TIM_ReadCapturedValue(&TimHandle,TIM_CHANNEL_2);	  
} 

/*******************************************************************************
* Function Name  : TouchPad_Get_MaxVal
* Description    : 读取n次,取最大值
* Input          : n：连续获取的次数
* Output         : None
* Return         : n次读数里面读到的最大读数值
* Note			 : None
*******************************************************************************/
uint16_t TouchPad_Get_MaxVal(uint8_t n)
{
	uint16_t temp=0;
	uint16_t res=0;
	
	while(n--)
	{
		temp = TouchPad_Get_Val(); //得到一次值
		if(temp > res)res = temp;
	}
	return res;
}  

/*******************************************************************************
* Function Name  : TouchPad_Init
* Description    : 初始化触摸按键,获得空载的时候触摸按键的取值
* Input          : None
* Output         : None
* Return         : 0,初始化成功;1,初始化失败
* Note			 : None
*******************************************************************************/
uint8_t TouchPad_Init(void)
{
	uint16_t buf[10];
	uint16_t temp;
	uint8_t i,j;
	
	/* 以1.5Mhz的频率计数  */
	TouchPad_TimxInit();

	//连续读取10次
	for(i = 0; i < 10; i++)
	{				 
		buf[i] = TouchPad_Get_Val();
		delay(3);	    
	}
	
	//排序
	for(i = 0; i < 9; i++)
	{
		for(j = i+1; j < 10; j++)
		{
			/* 升序排列 */
			if(buf[i]>buf[j])
			{
				temp = buf[i];
				buf[i] = buf[j];
				buf[j] = temp;
			}
		}
	}
	
	temp=0;
	/* 取中间的6个数据进行平均 */
	for(i = 2; i < 8; i++) temp += buf[i];
	tpad_default_val = temp/6;	
	
	/* 初始化遇到超过TOUCHPAD_ARR_MAX_VAL/2的数值,不正常! */
	if(tpad_default_val > TOUCHPAD_ARR_MAX_VAL/2) 
		return 1;
	
	return 0;		     	    					   
}

/*******************************************************************************
* Function Name  : TouchPad_Scan
* Description    : 扫描触摸按键
* Input          : mode:0,不支持连续触发(按下一次必须松开才能按下一次);
				        1,支持连续触发(可以一直按下)
* Output         : None
* Return         : 0,没有按下;1,有按下;	
* Note			 : None
*******************************************************************************/
uint8_t TouchPad_Scan()
{
	uint8_t res=0;
	uint8_t sample=5;		//默认采样次数为3次	 
	uint16_t rval;
	
	rval = TouchPad_Get_MaxVal(sample); 
	
	if(rval > (tpad_default_val*4))//大于tpad_default_val+(1/3)*tpad_default_val则有效
	{							 
		res = 1;	//keyen==0,有效 		     	    					   
	} 
	
	return res;
}	

