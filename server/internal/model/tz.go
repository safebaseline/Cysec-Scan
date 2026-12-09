// 时区口径：平台所有展示型时刻统一按中国标准时间（UTC+8）格式化。
// 服务进程的系统时区可能是任意值（部署机曾为 EST），若直接 time.Now().Format
// 会造成界面时间口径分裂（时间列按 +8、守护/监控等状态时刻按系统时区）。
// 放在 model（最底层、无 cysec 内部依赖）供 store/netproxy/vulnrule 等共同引用。
package model

import "time"

var localZone = time.FixedZone("CST", 8*3600) // 中国标准时间 UTC+8

// LocalZone 平台统一展示时区
func LocalZone() *time.Location { return localZone }

// NowLocalStr 当前中国时区时间（24 小时制字符串），与 store.NowLocal 同口径
func NowLocalStr() string { return time.Now().In(localZone).Format("2006-01-02 15:04:05") }
