//*****************************************************************************
//
//! \file socket.c
//! \brief 套接字(SOCKET)接口实现文件。
//! \details 套接字接口实现，对标伯克利套接字(Berkeley Socket)接口规范。
//! \version 1.0.3
//! \date 2013/10/21
//! \par 版本修订历史
//!       <2015/02/05> 注意事项
//!        此时间点后版本历史不再更新。
//!        请直接从GitHub下载最新版本。访问我们的ioLibrary GitHub仓库：
//!        >> https://github.com/Wiznet/ioLibrary_Driver
//!       <2014/05/01> V1.0.3，参考M20140501版本说明
//!         1. 隐式类型转换 → 显式类型转换。
//!         2. 在recvfrom()函数中用PACK_REMAINED替换0x01。
//!         3. 对connect()和sendto()中的目标IP地址进行有效性验证：
//!            如果uint8*类型的addr参数未按4字节地址对齐，转换uint32地址时会触发致命错误。
//!            将4字节addr值复制到临时uint32变量后再进行比较。
//!       <2013/12/20> V1.0.2，参考M20131220版本说明
//!                    移除编译警告。
//!       <2013/11/04> V1.0.1 第二次发布，参考"20131104"版本说明。
//!                    在sendto()函数中，新增清除超时中断状态(Sn_IR_TIMEOUT)的逻辑。
//!       <2013/10/21> 首次发布
//! \author MidnightCow
//! \copyright
//!
//! 版权所有 (c)  2013, 万智网科技有限公司(WIZnet Co., LTD)。
//! 保留所有权利。
//!
//! 遵循BSD开源协议发布：
//! 1. 源代码发布时必须保留上述版权声明、本条件列表和以下免责声明。
//! 2. 二进制形式发布时，必须在文档和/或附带材料中重现上述版权声明、
//!    本条件列表和以下免责声明。
//! 3. 未经事先书面许可，不得使用本软件的名称或贡献者名称来推广
//!    基于本软件的产品。
//!
//! 本软件按"原样"提供，不附带任何明示或暗示的担保，包括但不限于
//! 适销性和特定用途适用性的暗示担保。在任何情况下，版权所有者或
//! 贡献者均不对任何直接、间接、偶然、特殊、示例性或后果性损害
//! （包括但不限于替代商品或服务的采购、使用损失、数据丢失、利润损失、
//! 业务中断）承担责任，无论该损害是因合同、严格责任或侵权（包括疏忽
//! 或其他原因）造成的，即使已被告知可能发生此类损害。
//
//*****************************************************************************
#include "socket.h"

//M20150401 : 拼写错误修正
//#define SOCK_ANY_PORT_NUM  0xC000;
#define SOCK_ANY_PORT_NUM  0xC000  // 任意端口号起始值

static uint16_t sock_any_port = SOCK_ANY_PORT_NUM;    // 自动分配的任意端口号
static uint16_t sock_io_mode = 0;                     // 套接字IO模式（阻塞/非阻塞）
static uint16_t sock_is_sending = 0;                  // 套接字发送状态标记

static uint16_t sock_remained_size[_WIZCHIP_SOCK_NUM_] = {0, 0,};  // 各套接字剩余数据长度

//M20150601 : 用于外部声明
//static uint8_t  sock_pack_info[_WIZCHIP_SOCK_NUM_] = {0,};
uint8_t  sock_pack_info[_WIZCHIP_SOCK_NUM_] = {0,};    // 各套接字数据包状态信息
//

#if _WIZCHIP_ == 5200
static uint16_t sock_next_rd[_WIZCHIP_SOCK_NUM_] = {0,};  // W5200专用：下一个读取指针
#endif

//A20150601 : 适配W5300芯片
#if _WIZCHIP_ == 5300
uint8_t sock_remained_byte[_WIZCHIP_SOCK_NUM_] = {0,}; // 由wiz_recv_data()设置的剩余字节
#endif


// 套接字号有效性检查宏
#define CHECK_SOCKNUM()   \
   do{                    \
      if(sn >= _WIZCHIP_SOCK_NUM_) return SOCKERR_SOCKNUM;   \
   }while(0);             \

// 套接字模式检查宏
#define CHECK_SOCKMODE(mode)  \
   do{                     \
      if((getSn_MR(sn) & 0x0F) != mode) return SOCKERR_SOCKMODE;  \
   }while(0);              \

// TCP模式检查宏
#define CHECK_TCPMODE()                                           \
   do{                                                            \
      if((getSn_MR(sn) & 0x03) != 0x01) return SOCKERR_SOCKMODE;  \
   }while(0);

// 套接字初始化状态检查宏
#define CHECK_SOCKINIT()   \
   do{                     \
      if((getSn_SR(sn) != SOCK_INIT)) return SOCKERR_SOCKINIT; \
   }while(0);              \

// 数据长度有效性检查宏
#define CHECK_SOCKDATA()   \
   do{                     \
      if(len == 0) return SOCKERR_DATALEN;   \
   }while(0);              \

//teddy 240122 - 适配W6100/W6300
#if _WIZCHIP_ == W6100 || _WIZCHIP_ == W6300
// TCP模式检查宏（W6xxx专用）
#define CHECK_TCPMODE()                                           \
   do{                                                            \
      if((getSn_MR(sn) & 0x03) != 0x01) return SOCKERR_SOCKMODE;  \
   }while(0);

// UDP模式检查宏（W6xxx专用）
#define CHECK_UDPMODE()                                           \
   do{                                                            \
      if((getSn_MR(sn) & 0x03) != 0x02) return SOCKERR_SOCKMODE;  \
   }while(0);

// IP原始套接字模式检查宏（W6xxx专用）
#define CHECK_IPMODE()                                            \
   do{                                                            \
      if((getSn_MR(sn) & 0x07) != 0x03) return SOCKERR_SOCKMODE;  \
   }while(0);

// 数据报模式检查宏（W6xxx专用）
#define CHECK_DGRAMMODE()                                         \
   do{                                                            \
      if(getSn_MR(sn) == Sn_MR_CLOSED) return SOCKERR_SOCKMODE;   \
      if((getSn_MR(sn) & 0x03) == 0x01) return SOCKERR_SOCKMODE;  \
   }while(0);

// IP地址有效性检查宏（非零检查）
#define CHECK_IPZERO(addr, addrlen)                                  \
   do{                                                               \
      uint16_t ipzero= 0;                                            \
      for(uint8_t i=0; i<addrlen; i++)  ipzero += (uint16_t)addr[i]; \
      if (ipzero == 0) return SOCKERR_IPINVALID;                     \
   }while(0);

#endif

// 启用IPv6支持（W5500以上芯片）
#if (_WIZCHIP_ > W5500)
#define IPV6_AVAILABLE
#endif

#if 1
// 套接字模式宏定义（适配IPv4/IPv6）
#define Sn_MR_TCP4           (Sn_MR_TCP)   ///< 参考 @ref Sn_MR_TCP (IPv4 TCP模式)
#define Sn_MR_UDP4           (Sn_MR_UDP)   ///< 参考 @ref Sn_MR_UDP (IPv4 UDP模式)
#define Sn_MR_IPRAW4         (Sn_MR_IPRAW) ///< 参考 @ref Sn_MR_IPRAW (IPv4 IP原始套接字)   
#define Sn_MR_TCP6           (0x09)        ///< IPv6 TCP模式
#define Sn_MR_UDP6           (0x0A)        ///< IPv6 UDP模式
#define Sn_MR_IPRAW6         (0x0B)        ///< IPv6 IP原始套接字
#define Sn_MR_TCPD           (0x0D)        ///< 双栈TCP模式（IPv4+IPv6）
#define Sn_MR_UDPD           (0x0E)        ///< 双栈UDP模式（IPv4+IPv6）
#endif

// 以下代码段由lihan注释掉，保留原标记
#if 0 
static uint8_t addrlenTEST = -1 ;

// 设置W6xxx系列芯片的地址长度
void setAddrlen_W6x00(uint8_t num) {
    addrlenTEST = num;
}

// 检查W6xxx系列芯片的地址长度
uint8_t  checkAddrlen_W6x00() {
    //if (addrlenTEST < 0 )
    if ((addrlenTEST != 4)  && (addrlenTEST != 16)) {
        perror("错误: 地址长度未初始化");
    } else {
        printf("地址长度测试值 %d \r\n", addrlenTEST) ;
    }
    return addrlenTEST;
}

// 内联函数：设置W6xxx芯片地址长度
inline void inline_setAddrlen_W6x00(uint8_t num) {
#if (_WIZCHIP_ == 6100) || (_WIZCHIP_ == 6300)
    setAddrlen_W6x00(num);
#endif
}

// 内联函数：检查W6xxx芯片地址长度
inline uint8_t inline_CheckAddrlen_W6x00(void) {
#if (_WIZCHIP_ == 6100) || (_WIZCHIP_ == 6300)
    return  checkAddrlen_W6x00();
#else
    return 4;
#endif
}
#endif

/**
 * @brief 创建套接字（对标BSD socket()）
 * @param sn 套接字编号（0~_WIZCHIP_SOCK_NUM_-1）
 * @param protocol 协议类型（TCP/UDP/IPRAW等）
 * @param port 本地端口号（0表示自动分配）
 * @param flag 套接字标志（阻塞/非阻塞、多播等）
 * @return 成功返回套接字编号，失败返回错误码
 */
int8_t socket(uint8_t sn, uint8_t protocol, uint16_t port, uint8_t flag) {
    uint8_t taddr[16];
    uint16_t local_port = 0;
    
    // 检查套接字编号有效性
    CHECK_SOCKNUM();
    
    // 协议类型合法性检查
    switch (protocol & 0x0F) {
#ifdef IPV6_AVAILABLE
    case Sn_MR_TCP4 :  // IPv4 TCP模式
        getSIPR(taddr);       // 获取本地IP地址
        CHECK_IPZERO(taddr, 4);// 检查IP地址非零
        break;
    case Sn_MR_TCP6 :  // IPv6 TCP模式
        getLLAR(taddr);       // 获取本地链路层地址
        CHECK_IPZERO(taddr, 16);// 检查IPv6地址非零
        break;
    case Sn_MR_TCPD :  // 双栈TCP模式（IPv4+IPv6）
        getSIPR(taddr);       // 检查IPv4地址
        CHECK_IPZERO(taddr, 4);
        getLLAR(taddr);       // 检查IPv6地址
        CHECK_IPZERO(taddr, 16);
        break;
#else
    case Sn_MR_TCP : {  // IPv4 TCP模式（传统芯片）
        uint32_t taddr;
        getSIPR((uint8_t*)&taddr);  // 获取本地IP地址
        if (taddr == 0) {           // IP地址未配置
            return SOCKERR_SOCKINIT;
        }
        break;
    }
#endif
    case Sn_MR_UDP :     // UDP模式
    case Sn_MR_UDP6 :    // IPv6 UDP模式
    case Sn_MR_UDPD :    // 双栈UDP模式
    case Sn_MR_MACRAW :  // MAC原始套接字
    case Sn_MR_IPRAW4 :  // IPv4 IP原始套接字
    case Sn_MR_IPRAW6 :  // IPv6 IP原始套接字
        break;
#if ( _WIZCHIP_ < 5200 )
    case Sn_MR_PPPoE :   // PPPoE模式（W5100等老芯片）
        break;
#endif
    default :            // 不支持的协议类型
        return SOCKERR_SOCKMODE;
    }
    
    // 标志位合法性检查
    if ((flag & 0x04) != 0) {
        return SOCKERR_SOCKFLAG;
    }
#if _WIZCHIP_ == 5200
    if (flag & 0x10) {
        return SOCKERR_SOCKFLAG;
    }
#endif

    // 按协议类型检查标志位合法性
    if (flag != 0) {
        switch (protocol) {
#ifdef IPV6_AVAILABLE
        case Sn_MR_MACRAW:  // MAC原始套接字
            if ((flag & (SF_DHA_MANUAL | SF_FORCE_ARP)) != 0) {
                return SOCKERR_SOCKFLAG;
            }
            break;
        case Sn_MR_TCP4:    // IPv4 TCP
        case Sn_MR_TCP6:    // IPv6 TCP
        case Sn_MR_TCPD:    // 双栈TCP
            if ((flag & (SF_MULTI_ENABLE | SF_UNI_BLOCK)) != 0) {
                return SOCKERR_SOCKFLAG;
            }
            break;
        case Sn_MR_IPRAW4:  // IPv4 IP原始套接字
        case Sn_MR_IPRAW6:  // IPv6 IP原始套接字
            if (flag != 0) {
                return SOCKERR_SOCKFLAG;
            }
            break;
#else
        case Sn_MR_TCP:     // 传统TCP模式
#if _WIZCHIP_ == 5300
            if ((flag & (SF_TCP_NODELAY | SF_IO_NONBLOCK | SF_TCP_ALIGN)) == 0) {
                return SOCKERR_SOCKFLAG;
            }
#else
            if ((flag & (SF_TCP_NODELAY | SF_IO_NONBLOCK)) == 0) {
                return SOCKERR_SOCKFLAG;
            }
#endif
            break;
        case Sn_MR_UDP:     // 传统UDP模式
            if (flag & SF_IGMP_VER2) {
                if ((flag & SF_MULTI_ENABLE) == 0) {
                    return SOCKERR_SOCKFLAG;
                }
            }
#if _WIZCHIP_ == 5500
            if (flag & SF_UNI_BLOCK) {
                if ((flag & SF_MULTI_ENABLE) == 0) {
                    return SOCKERR_SOCKFLAG;
                }
            }
#endif
            break;
#endif
        default:
            break;
        }
    }
    
    // 先关闭该套接字（确保初始状态干净）
    close(sn);
    
    // 配置套接字模式寄存器
#if _WIZCHIP_ == 5300
    setSn_MR(sn, ((uint16_t)(protocol | (flag & 0xF0))) | (((uint16_t)(flag & 0x02)) << 7));
#else
    setSn_MR(sn, (protocol | (flag & 0xF0)));
#endif
#ifdef IPV6_AVAILABLE
    setSn_MR2(sn, flag & 0x03);  // IPv6相关模式配置
#endif
    
    // 端口号处理：0表示自动分配
    if (!port) {
        port = sock_any_port++;
        if (sock_any_port == 0xFFF0) {  // 端口号循环
            sock_any_port = SOCK_ANY_PORT_NUM;
        }
    }
    
    // 设置本地端口并打开套接字
    setSn_PORTR(sn, port);
    setSn_CR(sn, Sn_CR_OPEN);
    while (getSn_CR(sn));  // 等待命令执行完成
    
    // 配置IO模式（阻塞/非阻塞）
    sock_io_mode &= ~(1 << sn);
#ifndef IPV6_AVAILABLE
    sock_io_mode |= ((flag & SF_IO_NONBLOCK) << sn);
#else
    sock_io_mode |= ((flag & (SF_IO_NONBLOCK >> 3)) << sn);
#endif
    
    // 初始化套接字状态
    sock_is_sending &= ~(1 << sn);
    sock_remained_size[sn] = 0;
    sock_pack_info[sn] = PACK_COMPLETED;  // 数据包状态：完成
    
    // 等待套接字进入初始化状态
    while (getSn_SR(sn) == SOCK_CLOSED);
    
    return (int8_t)sn;
}

/**
 * @brief 关闭套接字（对标BSD close()）
 * @param sn 套接字编号
 * @return 成功返回SOCK_OK，失败返回错误码
 */
int8_t close(uint8_t sn) {
    CHECK_SOCKNUM();  // 检查套接字编号
    
    // W5300芯片特有的勘误1处理
#if   (_WIZCHIP_ == 5300)
    if (((getSn_MR(sn) & 0x0F) == Sn_MR_TCP) && (getSn_TX_FSR(sn) != getSn_TxMAX(sn))) {
        uint8_t destip[4] = {0, 0, 0, 1};  // 目标IP（无效地址）
        // 发送哑数据以解决W5300的TCP关闭问题
        setSn_MR(sn, Sn_MR_UDP);
        setSn_PORTR(sn, 0x3000);
        setSn_CR(sn, Sn_CR_OPEN);
        while (getSn_CR(sn) != 0);
        while (getSn_SR(sn) != SOCK_UDP);
        sendto(sn, destip, 1, destip, 0x3000); // 发送哑数据到无效地址
    };
#endif
    
    // 发送关闭命令
    setSn_CR(sn, Sn_CR_CLOSE);
    while (getSn_CR(sn));  // 等待命令执行完成
    
    // 清除所有中断标志
    setSn_IR(sn, 0xFF);
    
    // 重置套接字状态
    sock_io_mode &= ~(1 << sn);
    sock_is_sending &= ~(1 << sn);
    sock_remained_size[sn] = 0;
    sock_pack_info[sn] = PACK_NONE;
    
    // 等待套接字进入关闭状态
    while (getSn_SR(sn) != SOCK_CLOSED);
    
    return SOCK_OK;
}

/**
 * @brief 监听TCP连接（对标BSD listen()）
 * @param sn 套接字编号
 * @return 成功返回SOCK_OK，失败返回错误码
 */
int8_t listen(uint8_t sn) {
    CHECK_SOCKNUM();   // 检查套接字编号
    CHECK_TCPMODE();   // 检查TCP模式
    CHECK_SOCKINIT();  // 检查初始化状态
    
    // 发送监听命令
    setSn_CR(sn, Sn_CR_LISTEN);
    while (getSn_CR(sn));  // 等待命令执行完成
    
    // 等待进入监听状态
    while (getSn_SR(sn) != SOCK_LISTEN) {
        close(sn);
        return SOCKERR_SOCKCLOSED;
    }
    
    return SOCK_OK;
}

/**
 * @brief W5xxx系列芯片TCP连接函数（IPv4）
 * @param sn 套接字编号
 * @param addr 目标IP地址（4字节）
 * @param port 目标端口号
 * @return 成功返回SOCK_OK，失败返回错误码
 */
int8_t connect_W5x00(uint8_t sn, uint8_t * addr, uint16_t port) {
    return connect_IO_6(sn, addr, port, 4);
}

/**
 * @brief W6xxx系列芯片TCP连接函数（支持IPv4/IPv6）
 * @param sn 套接字编号
 * @param addr 目标IP地址
 * @param port 目标端口号
 * @param addrlen 地址长度（4=IPv4，16=IPv6）
 * @return 成功返回SOCK_OK，失败返回错误码
 */
int8_t connect_W6x00(uint8_t sn, uint8_t * addr, uint16_t port, uint8_t addrlen) {
    return connect_IO_6(sn, addr, port, addrlen);
}

/**
 * @brief 通用TCP连接处理函数（内部调用）
 * @param sn 套接字编号
 * @param addr 目标IP地址
 * @param port 目标端口号
 * @param addrlen 地址长度（4=IPv4，16=IPv6）
 * @return 成功返回SOCK_OK，失败返回错误码
 */
static int8_t connect_IO_6(uint8_t sn, uint8_t * addr, uint16_t port, uint8_t addrlen) {
    CHECK_SOCKNUM();   // 检查套接字编号
    CHECK_TCPMODE();   // 检查TCP模式
    CHECK_SOCKINIT();  // 检查初始化状态

#ifdef IPV6_AVAILABLE
    CHECK_IPZERO(addr, addrlen);  // 检查IP地址非零
#else
    // IP地址有效性检查（避免内存对齐错误）
    uint32_t taddr;
    taddr = ((uint32_t)addr[0] & 0x000000FF);
    taddr = (taddr << 8) + ((uint32_t)addr[1] & 0x000000FF);
    taddr = (taddr << 8) + ((uint32_t)addr[2] & 0x000000FF);
    taddr = (taddr << 8) + ((uint32_t)addr[3] & 0x000000FF);
    if (taddr == 0xFFFFFFFF || taddr == 0) {
        return SOCKERR_IPINVALID;
    }
#endif

    // 端口号检查（不能为0）
    if (port == 0) {
        return SOCKERR_PORTZERO;
    }

    // 设置目标端口
    setSn_DPORTR(sn, port);

    // 处理IPv4/IPv6地址
    if (addrlen == 16) {   // IPv6地址
#ifdef IPV6_AVAILABLE
        if (getSn_MR(sn) & 0x08) {
            setSn_DIP6R(sn, addr);
            setSn_CR(sn, Sn_CR_CONNECT6);
        } else
#endif
            return SOCKERR_SOCKMODE;
    } else {               // IPv4地址
        if (getSn_MR(sn) == Sn_MR_TCP6) {
            return SOCKERR_SOCKMODE;
        }
        setSn_DIPR(sn, addr);
        setSn_CR(sn, Sn_CR_CONNECT);
    }
    
    // 等待连接命令执行
    while (getSn_CR(sn));
    
    // 非阻塞模式处理
    if (sock_io_mode & (1 << sn)) {
        return SOCK_BUSY;
    }
    
    // 等待连接建立
    while (getSn_SR(sn) != SOCK_ESTABLISHED) {
        // 超时处理
        if (getSn_IR(sn) & Sn_IR_TIMEOUT) {
            setSn_IR(sn, Sn_IR_TIMEOUT);
            return SOCKERR_TIMEOUT;
        }
        // 套接字关闭处理
        if (getSn_SR(sn) == SOCK_CLOSED) {
            return SOCKERR_SOCKCLOSED;
        }
    }

    return SOCK_OK;
}

/**
 * @brief 断开TCP连接（对标BSD disconnect()）
 * @param sn 套接字编号
 * @return 成功返回SOCK_OK，失败返回错误码
 */
int8_t disconnect(uint8_t sn) {
    CHECK_SOCKNUM();   // 检查套接字编号
    CHECK_TCPMODE();   // 检查TCP模式
    
    // 套接字未关闭时发送断开命令
    if (getSn_SR(sn) != SOCK_CLOSED) {
        setSn_CR(sn, Sn_CR_DISCON);
        while (getSn_CR(sn));  // 等待命令执行
        
        // 重置发送状态
        sock_is_sending &= ~(1 << sn);
        
        // 非阻塞模式处理
        if (sock_io_mode & (1 << sn)) {
            return SOCK_BUSY;
        }
        
        // 等待连接关闭
        while (getSn_SR(sn) != SOCK_CLOSED) {
            // 超时处理
            if (getSn_IR(sn) & Sn_IR_TIMEOUT) {
                close(sn);
                return SOCKERR_TIMEOUT;
            }
        }
    }
    
    return SOCK_OK;
}

/**
 * @brief TCP数据发送函数（对标BSD send()）
 * @param sn 套接字编号
 * @param buf 待发送数据缓冲区
 * @param len 待发送数据长度
 * @return 成功返回发送字节数，失败返回错误码
 */
#if 1
int32_t send(uint8_t sn, uint8_t * buf, uint16_t len) {
    uint8_t tmp = 0;
    uint16_t freesize = 0;

#ifndef IPV6_AVAILABLE
    // 合法性检查
    CHECK_SOCKNUM();
    CHECK_SOCKMODE(Sn_MR_TCP);
    CHECK_SOCKDATA();
    
    // 检查套接字状态
    tmp = getSn_SR(sn);
    if (tmp != SOCK_ESTABLISHED && tmp != SOCK_CLOSE_WAIT) {
        return SOCKERR_SOCKSTATUS;
    }
    
    // 处理正在发送的状态
    if (sock_is_sending & (1 << sn)) {
        tmp = getSn_IR(sn);
        // 发送完成
        if (tmp & Sn_IR_SENDOK) {
            setSn_IR(sn, Sn_IR_SENDOK);
#if _WIZCHIP_ == 5200
            // W5200发送指针同步
            if (getSn_TX_RD(sn) != sock_next_rd[sn]) {
                setSn_CR(sn, Sn_CR_SEND);
                while (getSn_CR(sn));
                return SOCK_BUSY;
            }
#endif
            sock_is_sending &= ~(1 << sn);
        } 
        // 发送超时
        else if (tmp & Sn_IR_TIMEOUT) {
            close(sn);
            return SOCKERR_TIMEOUT;
        } 
        // 发送中
        else {
            return SOCK_BUSY;
        }
    }
#endif
    
    // 检查发送长度不超过最大缓冲区
    freesize = getSn_TxMAX(sn);
    if (len > freesize) {
        len = freesize;
    }
    
    // 等待发送缓冲区有足够空间
    while (1) {
        freesize = (uint16_t)getSn_TX_FSR(sn);
        tmp = getSn_SR(sn);
        
        // 检查套接字状态
        if ((tmp != SOCK_ESTABLISHED) && (tmp != SOCK_CLOSE_WAIT)) {
            if (tmp == SOCK_CLOSED) {
                close(sn);
            }
            return SOCKERR_SOCKSTATUS;
        }
        
        // 非阻塞模式：缓冲区不足返回忙
        if ((sock_io_mode & (1 << sn)) && (len > freesize)) {
            return SOCK_BUSY;
        }
        
        // 缓冲区足够则退出等待
        if (len <= freesize) {
            break;
        }
    }
    
    // 写入数据到发送缓冲区
    wiz_send_data(sn, buf, len);
    
#if _WIZCHIP_ == 5200
    // W5200更新发送指针
    sock_next_rd[sn] = getSn_TX_RD(sn) + len;
#endif

#if _WIZCHIP_ == 5300
    // W5300设置发送长度
    setSn_TX_WRSR(sn, len);
#endif
    
    // 处理重复发送
    if (sock_is_sending & (1 << sn)) {
        // 等待发送完成
        while (!(getSn_IR(sn) & Sn_IR_SENDOK)) {
            tmp = getSn_SR(sn);
            // 检查套接字状态
            if ((tmp != SOCK_ESTABLISHED) && (tmp != SOCK_CLOSE_WAIT)) {
                if ((tmp == SOCK_CLOSED) || (getSn_IR(sn) & Sn_IR_TIMEOUT)) {
                    close(sn);
                }
                return SOCKERR_SOCKSTATUS;
            }
            // 非阻塞模式返回忙
            if (sock_io_mode & (1 << sn)) {
                return SOCK_BUSY;
            }
        }
        // 清除发送完成中断
        setSn_IR(sn, Sn_IR_SENDOK);
    }
    
    // 发送数据命令
    setSn_CR(sn, Sn_CR_SEND);
    while (getSn_CR(sn));  // 等待命令执行
    
    // 标记发送中
    sock_is_sending |= (1 << sn);

    return len;
}
#else // 性能优化版本（lihan提供）
int32_t send(uint8_t sn, uint8_t * buf, uint16_t len) {
    uint8_t tmp = 0;
    uint16_t freesize = 0;

    // 限制最大发送长度
#define __FREESIZE__(i)  1024 * i
#define __FREESIZE__Value 8
    if (len > __FREESIZE__(__FREESIZE__Value)) {
        len = __FREESIZE__(__FREESIZE__Value);
    }

    // 等待发送缓冲区有足够空间
    while (1) {
        freesize = (uint16_t)getSn_TX_FSR(sn);
        if (len <= freesize) {
            break;
        }
    }
    
    // 写入数据并发送
    wiz_send_data(sn, buf, len);
    setSn_CR(sn, Sn_CR_SEND);
    while (getSn_CR(sn));  // 等待命令执行
    
    // 标记发送中
    sock_is_sending |= (1 << sn);

    return len;
}
#endif

/**
 * @brief TCP数据接收函数（对标BSD recv()）
 * @param sn 套接字编号
 * @param buf 接收数据缓冲区
 * @param len 期望接收数据长度
 * @return 成功返回接收字节数，失败返回错误码
 */
int32_t recv(uint8_t sn, uint8_t * buf, uint16_t len) {
    uint8_t  tmp = 0;
    uint16_t recvsize = 0;

#if   _WIZCHIP_ == 5300
    uint8_t head[2];
    uint16_t mr;
#endif

    // 合法性检查
    CHECK_SOCKNUM();
    CHECK_SOCKMODE(Sn_MR_TCP);
    CHECK_SOCKDATA();

    // 限制接收长度不超过最大缓冲区
    recvsize = getSn_RxMAX(sn);
    if (recvsize < len) {
        len = recvsize;
    }

#if _WIZCHIP_ == 5300
    if (sock_remained_size[sn] == 0) {
#endif
        // 等待接收数据
        while (1) {
            recvsize = (uint16_t)getSn_RX_RSR(sn);
            tmp = getSn_SR(sn);
            
            // 检查套接字状态
            if (tmp != SOCK_ESTABLISHED) {
                if (tmp == SOCK_CLOSE_WAIT) {
                    // CLOSE_WAIT状态下有数据则继续
                    if (recvsize != 0) {
                        break;
                    } 
                    // 无数据且发送缓冲区空则关闭
                    else if (getSn_TX_FSR(sn) == getSn_TxMAX(sn)) {
                        close(sn);
                        return SOCKERR_SOCKSTATUS;
                    }
                } else {
                    close(sn);
                    return SOCKERR_SOCKSTATUS;
                }
            }
            
#ifdef IPV6_AVAILABLE
            if (recvsize != 0) {
                break;
            }
            if (sock_io_mode & (1 << sn)) {
                return SOCK_BUSY;
            }
#else
            if (sock_io_mode & (1 << sn)) {
                return SOCK_BUSY;
            }
            if (recvsize != 0) {
                break;
            }
#endif
        };
#if _WIZCHIP_ == 5300
    }
#endif

    // W5300特殊处理
#if _WIZCHIP_ == 5300
    if ((sock_remained_size[sn] == 0) || (getSn_MR(sn) & Sn_MR_ALIGN)) {
        mr = getMR();
        if ((getSn_MR(sn) & Sn_MR_ALIGN) == 0) {
            // 读取数据包头部（长度信息）
            wiz_recv_data(sn, head, 2);
            if (mr & MR_FS) {
                recvsize = (((uint16_t)head[1]) << 8) | ((uint16_t)head[0]);
            } else {
                recvsize = (((uint16_t)head[0]) << 8) | ((uint16_t)head[1]);
            }
            sock_pack_info[sn] = PACK_FIRST;
        }
        sock_remained_size[sn] = recvsize;
    }
    
    // 限制接收长度不超过剩余数据
    if (len > sock_remained_size[sn]) {
        len = sock_remained_size[sn];
    }
    recvsize = len;
    
    // 处理剩余字节
    if (sock_pack_info[sn] & PACK_FIFOBYTE) {
        *buf = sock_remained_byte[sn];
        buf++;
        sock_pack_info[sn] &= ~(PACK_FIFOBYTE);
        recvsize -= 1;
        sock_remained_size[sn] -= 1;
    }
    
    // 读取数据
    if (recvsize != 0) {
        wiz_recv_data(sn, buf, recvsize);
        setSn_CR(sn, Sn_CR_RECV);
        while (getSn_CR(sn));
    }
    
    // 更新剩余数据长度
    sock_remained_size[sn] -= recvsize;
    if (sock_remained_size[sn] != 0) {
        sock_pack_info[sn] |= PACK_REMAINED;
        if (recvsize & 0x1) {
            sock_pack_info[sn] |= PACK_FIFOBYTE;
        }
    } else {
        sock_pack_info[sn] = PACK_COMPLETED;
    }
    
    // 对齐模式下清空剩余长度
    if (getSn_MR(sn) & Sn_MR_ALIGN) {
        sock_remained_size[sn] = 0;
    }
#else
    // 非W5300芯片处理逻辑
    if (recvsize < len) {
        len = recvsize;
    }
    
    // 读取数据并确认接收
    wiz_recv_data(sn, buf, len);
    setSn_CR(sn, Sn_CR_RECV);
    while (getSn_CR(sn));
#endif

    return (int32_t)len;
}

/**
 * @brief W5xxx系列芯片UDP数据发送函数（IPv4）
 * @param sn 套接字编号
 * @param buf 待发送数据缓冲区
 * @param len 待发送数据长度
 * @param addr 目标IP地址（4字节）
 * @param port 目标端口号
 * @return 成功返回发送字节数，失败返回错误码
 */
int32_t sendto_W5x00(uint8_t sn, uint8_t * buf, uint16_t len, uint8_t * addr, uint16_t port) {
    return sendto_IO_6(sn,   buf,  len,   addr,  port, 4);
}

/**
 * @brief W6xxx系列芯片UDP数据发送函数（支持IPv4/IPv6）
 * @param sn 套接字编号
 * @param buf 待发送数据缓冲区
 * @param len 待发送数据长度
 * @param addr 目标IP地址
 * @param port 目标端口号
 * @param addrlen 地址长度（4=IPv4，16=IPv6）
 * @return 成功返回发送字节数，失败返回错误码
 */
int32_t sendto_W6x00(uint8_t sn, uint8_t * buf, uint16_t len, uint8_t * addr, uint16_t port, uint8_t addrlen) {
    return sendto_IO_6(sn,  buf,  len,   addr,  port, addrlen);
}

/**
 * @brief 通用UDP数据发送处理函数（内部调用）
 * @param sn 套接字编号
 * @param buf 待发送数据缓冲区
 * @param len 待发送数据长度
 * @param addr 目标IP地址
 * @param port 目标端口号
 * @param addrlen 地址长度（4=IPv4，16=IPv6）
 * @return 成功返回发送字节数，失败返回错误码
 */
static int32_t sendto_IO_6(uint8_t sn, uint8_t * buf, uint16_t len, uint8_t * addr, uint16_t port, uint8_t addrlen) {
    uint8_t tmp = 0;
    uint8_t tcmd = Sn_CR_SEND;
    uint16_t freesize = 0;
    uint32_t taddr;

    // 检查套接字编号
    CHECK_SOCKNUM();
    
    // 检查套接字模式（UDP/IPRAW/MACRAW）
    switch (getSn_MR(sn) & 0x0F) {
    case Sn_MR_UDP:
    case Sn_MR_MACRAW:
    case Sn_MR_IPRAW:
    case Sn_MR_IPRAW6:
        break;
    default:
        return SOCKERR_SOCKMODE;
    }
    
    // 配置目标地址
    tmp = getSn_MR(sn);
    if (tmp != Sn_MR_MACRAW) {
        if (addrlen == 16) {    // IPv6地址
#ifdef IPV6_AVAILABLE
            if (tmp & 0x08) {
                setSn_DIP6R(sn, addr);
                tcmd = Sn_CR_SEND6;
            } else
#endif
                return SOCKERR_SOCKMODE;
        } else if (addrlen == 4) { // IPv4地址
            if (tmp == Sn_MR_UDP6 || tmp == Sn_MR_IPRAW6) {
                return SOCKERR_SOCKMODE;
            }
            setSn_DIPR(sn, addr);
            tcmd = Sn_CR_SEND;
        } else {
            return SOCKERR_IPINVALID;
        }
    }
    
    // UDP模式下配置目标端口
    if ((tmp & 0x03) == 0x02) {
        if (port) {
            setSn_DPORTR(sn, port);
        } else {
            return SOCKERR_PORTZERO;
        }
    }

#ifndef IPV6_AVAILABLE
    // 数据长度检查
    CHECK_SOCKDATA();
    
    // IP地址有效性检查
    taddr = ((uint32_t)addr[0]) & 0x000000FF;
    taddr = (taddr << 8) + ((uint32_t)addr[1] & 0x000000FF);
    taddr = (taddr << 8) + ((uint32_t)addr[2] & 0x000000FF);
    taddr = (taddr << 8) + ((uint32_t)addr[3] & 0x000000FF);
    
    // 非MACRAW模式下检查IP和端口
    if ((taddr == 0) && ((getSn_MR(sn)&Sn_MR_MACRAW) != Sn_MR_MACRAW)) {
        return SOCKERR_IPINVALID;
    }
    if ((port  == 0) && ((getSn_MR(sn)&Sn_MR_MACRAW) != Sn_MR_MACRAW)) {
        return SOCKERR_PORTZERO;
    }
    
    // 检查套接字状态
    tmp = getSn_SR(sn);
    if ((tmp != SOCK_MACRAW) && (tmp != SOCK_UDP) && (tmp != SOCK_IPRAW)) {
        return SOCKERR_SOCKSTATUS;
    }

    // 配置目标IP和端口
    setSn_DIPR(sn, addr);
    setSn_DPORT(sn, port);
#endif

    // 限制发送长度不超过最大缓冲区
    freesize = getSn_TxMAX(sn);
    if (len > freesize) {
        len = freesize;
    }

    // 等待发送缓冲区有足够空间
    while (1) {
        freesize = getSn_TX_FSR(sn);
        if (getSn_SR(sn) == SOCK_CLOSED) {
            return SOCKERR_SOCKCLOSED;
        }
        if ((sock_io_mode & (1 << sn)) && (len > freesize)) {
            return SOCK_BUSY;
        }
        if (len <= freesize) {
            break;
        }
    };
    
    // 写入数据到发送缓冲区
    wiz_send_data(sn, buf, len);

#if _WIZCHIP_ < 5500   // W5500之前芯片的ARP勘误处理
    getSIPR((uint8_t *)&taddr);
    if (taddr == 0) {
        getSUBR((uint8_t*)&taddr);
        setSUBR((uint8_t*)"\x00\x00\x00\x00");
    } else {
        taddr = 0;
    }
#endif

    // 发送数据命令
#ifdef IPV6_AVAILABLE
    setSn_CR(sn, tcmd);
#else
#if _WIZCHIP_ == 5300
    setSn_TX_WRSR(sn, len);
#endif
    setSn_CR(sn, Sn_CR_SEND);
#endif
    while (getSn_CR(sn));  // 等待命令执行
    
    // 等待发送完成
    while (1) {
        tmp = getSn_IR(sn);
        // 发送完成
        if (tmp & Sn_IR_SENDOK) {
            setSn_IR(sn, Sn_IR_SENDOK);
            break;
        }
        // 发送超时
        else if (tmp & Sn_IR_TIMEOUT) {
            setSn_IR(sn, Sn_IR_TIMEOUT);
#if _WIZCHIP_ < 5500   // ARP勘误恢复
            if (taddr) {
                setSUBR((uint8_t*)&taddr);
            }
#endif
            return SOCKERR_TIMEOUT;
        }
    }

#if _WIZCHIP_ < 5500   // ARP勘误恢复
    if (taddr) {
        setSUBR((uint8_t*)&taddr);
    }
#endif

    return (int32_t)len;
}

/**
 * @brief W5xxx系列芯片UDP数据接收函数（IPv4）
 * @param sn 套接字编号
 * @param buf 接收数据缓冲区
 * @param len 期望接收数据长度
 * @param addr 输出：发送端IP地址（4字节）
 * @param port 输出：发送端端口号
 * @return 成功返回接收字节数，失败返回错误码
 */
int32_t recvfrom_W5x00(uint8_t sn, uint8_t * buf, uint16_t len, uint8_t * addr, uint16_t *port) {
    uint8_t addrlen = 4;
    uint8_t *dummy = &addrlen;
    return recvfrom_IO_6(sn,   buf,  len,   addr,  port, dummy);
}

/**
 * @brief W6xxx系列芯片UDP数据接收函数（支持IPv4/IPv6）
 * @param sn 套接字编号
 * @param buf 接收数据缓冲区
 * @param len 期望接收数据长度
 * @param addr 输出：发送端IP地址
 * @param port 输出：发送端端口号
 * @param addrlen 输出：地址长度（4=IPv4，16=IPv6）
 * @return 成功返回接收字节数，失败返回错误码
 */
int32_t recvfrom_W6x00(uint8_t sn, uint8_t * buf, uint16_t len, uint8_t * addr, uint16_t *port, uint8_t *addrlen) {
    return recvfrom_IO_6(sn,  buf,  len,   addr,  port, addrlen);
}

/**
 * @brief 通用UDP数据接收处理函数（内部调用）
 * @param sn 套接字编号
 * @param buf 接收数据缓冲区
 * @param len 期望接收数据长度
 * @param addr 输出：发送端IP地址
 * @param port 输出：发送端端口号
 * @param addrlen 输出：地址长度（4=IPv4，16=IPv6）
 * @return 成功返回接收字节数，失败返回错误码
 */
static int32_t recvfrom_IO_6(uint8_t sn, uint8_t * buf, uint16_t len, uint8_t * addr, uint16_t *port, uint8_t *addrlen) {
#if _WIZCHIP_ == 5300
    uint16_t mr;
    uint16_t mr1;
#else
    uint8_t  mr;
#endif
    uint8_t  head[8];
    uint16_t pack_len = 0;

    // 合法性检查
    CHECK_SOCKNUM();
    CHECK_SOCKDATA();

#if _WIZCHIP_ == 5300
    mr1 = getMR();
#endif

    // 检查套接字模式
    switch ((mr = getSn_MR(sn)) & 0x0F) {
    case Sn_MR_UDP:
    case Sn_MR_IPRAW:
    case Sn_MR_IPRAW6:
    case Sn_MR_MACRAW:
        break;
#if ( _WIZCHIP_ < 5200 )
    case Sn_MR_PPPoE:
        break;
#endif
    default:
        return SOCKERR_SOCKMODE;
    }

    // 等待接收数据
    if (sock_remained_size[sn] == 0) {
        while (1) {
            pack_len = getSn_RX_RSR(sn);
            if (getSn_SR(sn) == SOCK_CLOSED) {
                return SOCKERR_SOCKCLOSED;
            }
#ifndef IPV6_AVAILABLE
            if ((sock_io_mode & (1 << sn)) && (pack_len == 0)) {
                return SOCK_BUSY;
            }
            if (pack_len != 0) {
                break;
            }
#else
            if (pack_len != 0) {
                sock_pack_info[sn] = PACK_NONE;
                break;
            }
            if (sock_io_mode & (1 << sn)) {
                return SOCK_BUSY;
            }
#endif
        };
    }

#ifdef IPV6_AVAILABLE
    // 读取IPv6数据包头部（长度信息）
    wiz_recv_data(sn, head, 2);
    setSn_CR(sn, Sn_CR_RECV);
    while (getSn_CR(sn));
    pack_len = head[0] & 0x07;
    pack_len = (pack_len << 8) + head[1];
#endif

    // 按套接字模式处理
    switch (mr & 0x07) {
    case Sn_MR_UDP4 :
    case Sn_MR_UDP6:
    case Sn_MR_UDPD:
#ifdef IPV6_AVAILABLE
        if (addr == 0) {
            return SOCKERR_ARG;
        }

        // 获取地址类型（IPv4/IPv6）
        sock_pack_info[sn] = head[0] & 0xF8;
        if (sock_pack_info[sn] & PACK_IPv6) {
            *addrlen = 16 ;
        } else {
            *addrlen = 4 ;
        }
        
        // 读取发送端IP地址
        wiz_recv_data(sn, addr, *addrlen);
        setSn_CR(sn, Sn_CR_RECV);
        while (getSn_CR(sn));
#else
        // IPv4 UDP处理
        if (sock_remained_size[sn] == 0) {
            // 读取数据包头部（IP+端口+长度）
            wiz_recv_data(sn, head, 8);
            setSn_CR(sn, Sn_CR_RECV);
            while (getSn_CR(sn));
            
#if _WIZCHIP_ == 5300
            if (mr1 & MR_FS) {
                addr[0] = head[1];
                addr[1] = head[0];
                addr[2] = head[3];
                addr[3] = head[2];
                *port = head[5];
                *port = (*port << 8) + head[4];
                sock_remained_size[sn] = head[7];
                sock_remained_size[sn] = (sock_remained_size[sn] << 8) + head[6];
            } else {
#endif
                addr[0] = head[0];
                addr[1] = head[1];
                addr[2] = head[2];
                addr[3] = head[3];
                *port = head[4];
                *port = (*port << 8) + head[5];
                sock_remained_size[sn] = head[6];
                sock_remained_size[sn] = (sock_remained_size[sn] << 8) + head[7];
#if _WIZCHIP_ == 5300
            }
#endif
            sock_pack_info[sn] = PACK_FIRST;
        }
        
        // 限制接收长度
        if (len < sock_remained_size[sn]) {
            pack_len = len;
        } else {
            pack_len = sock_remained_size[sn];
        }
        len = pack_len;
        
        // W5300剩余字节处理
#if _WIZCHIP_ == 5300
        if (sock_pack_info[sn] & PACK_FIFOBYTE) {
            *buf++ = sock_remained_byte[sn];
            pack_len -= 1;
            sock_remained_size[sn] -= 1;
            sock_pack_info[sn] &= ~PACK_FIFOBYTE;
        }
#endif
        
        // 读取数据
        wiz_recv_data(sn, buf, pack_len);
#endif
        break;
    
    case Sn_MR_MACRAW :
        // MAC原始套接字处理
        if (sock_remained_size[sn] == 0) {
#ifndef IPV6_AVAILABLE
            // 读取数据包长度
            wiz_recv_data(sn, head, 2);
            setSn_CR(sn, Sn_CR_RECV);
            while (getSn_CR(sn));
#endif
            sock_remained_size[sn] = head[0];
            sock_remained_size[sn] = (sock_remained_size[sn] << 8) + head[1] - 2;
            
#if _WIZCHIP_ == W5300
            // W5300长度对齐处理
            if (sock_remained_size[sn] & 0x01) {
                sock_remained_size[sn] = sock_remained_size[sn] + 1 - 4;
            } else {
                sock_remained_size[sn] -= 4;
            }
#endif
            
            // 长度检查（以太网最大帧长1514）
            if (sock_remained_size[sn] > 1514) {
                close(sn);
                return SOCKFATAL_PACKLEN;
            }
            sock_pack_info[sn] = PACK_FIRST;
        }
        
        // 限制接收长度
        if (len < sock_remained_size[sn]) {
            pack_len = len;
        } else {
            pack_len = sock_remained_size[sn];
        }
        
        // 读取数据
        wiz_recv_data(sn, buf, pack_len);
        break;
    
    case Sn_MR_IPRAW6:
    case Sn_MR_IPRAW4 :
        // IP原始套接字处理
        if (sock_remained_size[sn] == 0) {
#ifndef IPV6_AVAILABLE
            // 读取IP头部和长度
            wiz_recv_data(sn, head, 6);
            setSn_CR(sn, Sn_CR_RECV);
            while (getSn_CR(sn));
            
            addr[0] = head[0];
            addr[1] = head[1];
            addr[2] = head[2];
            addr[3] = head[3];
            sock_remained_size[sn] = head[4];
            sock_remained_size[sn] = (sock_remained_size[sn] << 8) + head[5];
            sock_pack_info[sn] = PACK_FIRST;
            
            // 限制接收长度
            if (len < sock_remained_size[sn]) {
                pack_len = len;
            } else {
                pack_len = sock_remained_size[sn];
            }
            
            // 读取数据
            wiz_recv_data(sn, buf, pack_len);
#else
            if (*addr == 0) {
                return SOCKERR_ARG;
            }
            // 获取地址类型
            sock_pack_info[sn] = head[0] & 0xF8;
            if (sock_pack_info[sn] & PACK_IPv6) {
                *addrlen = 16;
            } else {
                *addrlen = 4;
            }
            // 读取发送端IP地址
            wiz_recv_data(sn, addr, *addrlen);
            setSn_CR(sn, Sn_CR_RECV);
            while (getSn_CR(sn));
#endif
        }
        break;
    
    default:
        // 未知模式：忽略数据
        wiz_recv_ignore(sn, pack_len);
        sock_remained_size[sn] = pack_len;
        break;
    }

#ifdef IPV6_AVAILABLE
    // IPv6数据处理
    sock_remained_size[sn] = pack_len;
    sock_pack_info[sn] |= PACK_FIRST;
    
    // UDP模式下读取端口号
    if ((getSn_MR(sn) & 0x03) == 0x02) {
        if (port == 0) {
            return SOCKERR_ARG;
        }
        wiz_recv_data(sn, head, 2);
        *port = (((((uint16_t)head[0])) << 8) + head[1]);
        setSn_CR(sn, Sn_CR_RECV);
        while (getSn_CR(sn));
    }

    // 限制接收长度
    if (len < sock_remained_size[sn]) {
        pack_len = len;
    } else {
        pack_len = sock_remained_size[sn];
    }
    
    // 读取数据
    wiz_recv_data(sn, buf, pack_len);
    setSn_CR(sn, Sn_CR_RECV);
    while (getSn_CR(sn)) ;

    // 更新剩余数据
    sock_remained_size[sn] -= pack_len;
    if (sock_remained_size[sn] != 0) {
        sock_pack_info[sn] |= PACK_REMAINED;
    } else {
        sock_pack_info[sn] |= PACK_COMPLETED;
    }
#else
    // IPv4数据处理
    setSn_CR(sn, Sn_CR_RECV);
    while (getSn_CR(sn)) ;
    
    // 更新剩余数据
    sock_remained_size[sn] -= pack_len;
    if (sock_remained_size[sn] != 0) {
        sock_pack_info[sn] |= PACK_REMAINED;
#if _WIZCHIP_ == 5300
        if (pack_len & 0x01) {
            sock_pack_info[sn] |= PACK_FIFOBYTE;
        }
#endif
    } else {
        sock_pack_info[sn] = PACK_COMPLETED;
    }
#if _WIZCHIP_ == 5300
    pack_len = len;
#endif
#endif

    return (int32_t)pack_len;
}

/**
 * @brief 套接字控制函数（设置/获取套接字参数）
 * @param sn 套接字编号
 * @param cstype 控制类型（见ctlsock_type枚举）
 * @param arg 参数缓冲区（输入/输出）
 * @return 成功返回SOCK_OK，失败返回错误码
 */
int8_t  ctlsocket(uint8_t sn, ctlsock_type cstype, void* arg) {
    uint8_t tmp = 0;
    CHECK_SOCKNUM();  // 检查套接字编号
    tmp = *((uint8_t*)arg);
    
    switch (cstype) {
    case CS_SET_IOMODE:  // 设置IO模式（阻塞/非阻塞）
        if (tmp == SOCK_IO_NONBLOCK) {
            sock_io_mode |= (1 << sn);
        } else if (tmp == SOCK_IO_BLOCK) {
            sock_io_mode &= ~(1 << sn);
        } else {
            return SOCKERR_ARG;
        }
        break;
    
    case CS_GET_IOMODE:  // 获取IO模式
        *((uint8_t*)arg) = (uint8_t)((sock_io_mode >> sn) & 0x0001);
        break;
    
    case CS_GET_MAXTXBUF:  // 获取最大发送缓冲区
        *((uint16_t*)arg) = getSn_TxMAX(sn);
        break;
    
    case CS_GET_MAXRXBUF:  // 获取最大接收缓冲区
        *((uint16_t*)arg) = getSn_RxMAX(sn);
        break;
    
    case CS_CLR_INTERRUPT:  // 清除中断标志
        if (tmp > SIK_ALL) {
            return SOCKERR_ARG;
        }
        setSn_IR(sn, tmp);
        break;
    
    case CS_GET_INTERRUPT:  // 获取中断标志
        *((uint8_t*)arg) = getSn_IR(sn);
        break;
    
#if _WIZCHIP_ != 5100
    case CS_SET_INTMASK:  // 设置中断掩码
        if (tmp > SIK_ALL) {
            return SOCKERR_ARG;
        }
        setSn_IMR(sn, tmp);
        break;
    
    case CS_GET_INTMASK:  // 获取中断掩码
        *((uint8_t*)arg) = getSn_IMR(sn);
        break;
#endif

#ifdef IPV6_AVAILABLE
    case CS_SET_PREFER:  // 设置IP版本偏好（IPv4/IPv6）
        if ((tmp & 0x03) == 0x01) {
            return SOCKERR_ARG;
        }
        setSn_PSR(sn, tmp);
        break;
    
    case CS_GET_PREFER:  // 获取IP版本偏好
        *(uint8_t*) arg = getSn_PSR(sn);
        break;
#endif
    
    default:  // 不支持的控制类型
        return SOCKERR_ARG;
    }
    
    return SOCK_OK;
}

/**
 * @brief 设置套接字选项（对标BSD setsockopt()）
 * @param sn 套接字编号
 * @param sotype 选项类型（见sockopt_type枚举）
 * @param arg 参数缓冲区（输入）
 * @return 成功返回SOCK_OK，失败返回错误码
 */
int8_t  setsockopt(uint8_t sn, sockopt_type sotype, void* arg) {
    CHECK_SOCKNUM();  // 检查套接字编号
    
    switch (sotype) {
    case SO_TTL:  // 设置TTL（生存时间）
        setSn_TTL(sn, *(uint8_t*)arg);
        break;
    
    case SO_TOS:  // 设置TOS（服务类型）
        setSn_TOS(sn, *(uint8_t*)arg);
        break;
    
    case SO_MSS:  // 设置MSS（最大分段大小）
        setSn_MSSR(sn, *(uint16_t*)arg);
        break;
    
    case SO_DESTIP:  // 设置目标IP地址
#ifdef IPV6_AVAILABLE
        if (((wiz_IPAddress *)arg)->len == 16) {
            setSn_DIP6R(sn, ((wiz_IPAddress*)arg)->ip);
        } else
#endif
            setSn_DIPR(sn, (uint8_t*)arg);
        break;
    
    case SO_DESTPORT:  // 设置目标端口号
        setSn_DPORTR(sn, *(uint16_t*)arg);
        break;
    
#if _WIZCHIP_ != 5100
    case SO_KEEPALIVESEND:  // 发送TCP保活包
        CHECK_TCPMODE();
#if _WIZCHIP_ > 5200
        if (getSn_KPALVTR(sn) != 0) {
            return SOCKERR_SOCKOPT;
        }
#endif
        setSn_CR(sn, Sn_CR_SEND_KEEP);
        while (getSn_CR(sn) != 0) {
            if (getSn_IR(sn) & Sn_IR_TIMEOUT) {
                setSn_IR(sn, Sn_IR_TIMEOUT);
                return SOCKERR_TIMEOUT;
            }
        }
        break;

#if _WIZCHIP_ > 5200
    case SO_KEEPALIVEAUTO:  // 设置自动保活时间
        CHECK_TCPMODE();
        setSn_KPALVTR(sn, *(uint8_t*)arg);
        break;
#endif
#endif
    
    default:  // 不支持的选项
        return SOCKERR_ARG;
    }
    
    return SOCK_OK;
}

/**
 * @brief 获取套接字选项（对标BSD getsockopt()）
 * @param sn 套接字编号
 * @param sotype 选项类型（见sockopt_type枚举）
 * @param arg 参数缓冲区（输出）
 * @return 成功返回SOCK_OK，失败返回错误码
 */
int8_t getsockopt(uint8_t sn, sockopt_type sotype, void* arg) {
    CHECK_SOCKNUM();  // 检查套接字编号
    
    switch (sotype) {
    case SO_FLAG:  // 获取套接字标志
#ifdef IPV6_AVAILABLE
        *(uint8_t*)arg = (getSn_MR(sn) & 0xF0) | (getSn_MR2(sn)) | ((uint8_t)(((sock_io_mode >> sn) & 0x0001) << 3));
#endif
        *(uint8_t*)arg = getSn_MR(sn) & 0xF0;
        break;
    
    case SO_TTL:  // 获取TTL值
        *(uint8_t*) arg = getSn_TTL(sn);
        break;
    
    case SO_TOS:  // 获取TOS值
        *(uint8_t*) arg = getSn_TOS(sn);
        break;
    
    case SO_MSS:  // 获取MSS值
        *(uint16_t*) arg = getSn_MSSR(sn);
        break;
    
    case SO_DESTIP:  // 获取目标IP地址
#ifdef IPV6_AVAILABLE
        CHECK_TCPMODE();
        if (getSn_ESR(sn) & TCPSOCK_MODE) { // IPv6模式
            getSn_DIP6R(sn, ((wiz_IPAddress*)arg)->ip);
            ((wiz_IPAddress*)arg)->len = 16;
        } else { // IPv4模式
            getSn_DIPR(sn, ((wiz_IPAddress*)arg)->ip);
            ((wiz_IPAddress*)arg)->len = 4;
        }
        break;
#else
        getSn_DIPR(sn, (uint8_t*)arg);
        break;
#endif
    
    case SO_DESTPORT:  // 获取目标端口号
        *(uint16_t*) arg = getSn_DPORTR(sn);
        break;
    
#if  _WIZCHIP_ > 5200
    case SO_KEEPALIVEAUTO:  // 获取自动保活时间
        CHECK_TCPMODE();
        *(uint16_t*) arg = getSn_KPALVTR(sn);
        break;
#endif
    
    case SO_SENDBUF:  // 获取发送缓冲区剩余空间
        *(uint16_t*) arg = getSn_TX_FSR(sn);
        break;
    
    case SO_RECVBUF:  // 获取接收缓冲区可用数据长度
        *(uint16_t*) arg = getSn_RX_RSR(sn);
        break;
    
    case SO_STATUS:  // 获取套接字状态
        *(uint8_t*) arg = getSn_SR(sn);
        break;

#ifdef IPV6_AVAILABLE
    case SO_EXTSTATUS:  // 获取扩展状态（IPv6）
        CHECK_TCPMODE();
        *(uint8_t*) arg = getSn_ESR(sn) & 0x07;
        break;
    
    case SO_REMAINSIZE:  // 获取剩余数据长度
        if (getSn_MR(sn) == SOCK_CLOSED) {
            return SOCKERR_SOCKSTATUS;
        }
        if (getSn_MR(sn) & 0x01) {
            *(uint16_t*)arg = getSn_RX_RSR(sn);
        } else {
            *(uint16_t*)arg = sock_remained_size[sn];
        }
        break;
    
    case SO_PACKINFO:  // 获取数据包状态
        if (getSn_MR(sn) == SOCK_CLOSED) {
            return SOCKERR_SOCKSTATUS;
        }
        if (getSn_MR(sn) & 0x01) {
            return SOCKERR_SOCKMODE;
        } else {
            *(uint8_t*)arg = sock_pack_info[sn];
        }
        break;
    
    case SO_MODE:  // 获取套接字模式
        *(uint8_t*) arg = 0x0F & getSn_MR(sn);
        break;
#else
    case SO_REMAINSIZE:  // 获取剩余数据长度
        if (getSn_MR(sn) & Sn_MR_TCP) {
            *(uint16_t*)arg = getSn_RX_RSR(sn);