// SPDX-License-Identifier: Apache-2.0

package slmp

// Family is the PLC family (spec/06 §2.1).
type Family uint8

const (
	IQR Family = iota
	Q
	L
	IQF
)

// Limits are the per-request point limits (REQ-12). A cost limit is words*RandomWriteWordW + dwords*RandomWriteDWordW
// <= RandomWriteWordCost.
type Limits struct {
	ReadBits, WriteBits   int // 0401/1401 bit units
	ReadWords, WriteWords int // 0401/1401 word units
	RandomRead            int // 0403: word + dword access points
	RandomWriteBits       int // 1402 bit units
	RandomWriteWordCost   int // 1402 word units: budget
	RandomWriteWordW      int // 1402 weight of a word point
	RandomWriteDWordW     int // 1402 weight of a double word point
	LongCounterRead       int // 0401 LCN, 0 = not allowed
	LongTimerRead         int // 0401 LTN, LSTN, 0 = not allowed
}

// LimitsFor returns the limits for a family, subcommand style and data code. FX5 ignores the style (it has no
// 0002/0003, OQ-14) and, per spec/03 §4.3, takes the lower of the CPU-module and intelligent-function-module tables.
// ASCII "x 2" formulas are expressed as halved maxima.
func LimitsFor(f Family, s Style, c DataCode) Limits {
	if f == IQF {
		return fx5Limits(c)
	}
	// Q/L and iQ-R share one table by subcommand style.
	l := Limits{
		ReadBits: 7168, WriteBits: 7168, // binary 1-7168 points [SLMP §5.2 p.46 (0401), p.51 (1401)]
		ReadWords: 960, WriteWords: 960, // 1-960 points, both codes [SLMP §5.2 p.46, 51]
		RandomRead:          192,                                               // 0000/0001: 1 <= words + dwords <= 192 [SLMP §5.2 p.55]
		RandomWriteBits:     188,                                               // 1-188 [SLMP §5.2 p.59]
		RandomWriteWordCost: 1920, RandomWriteWordW: 12, RandomWriteDWordW: 14, // [SLMP §5.2 p.59]
	}
	if c == ASCII {
		l.ReadBits, l.WriteBits = 3584, 3584 // ASCII 1-3584 points [SLMP §5.2 p.46, 51]
	}
	if s == StyleIQR {
		l.RandomRead = 96           // 0002: <= 96 [SLMP §5.2 p.55]
		l.RandomWriteBits = 94      // 0003/0002: 1-94 [SLMP §5.2 p.59]
		l.RandomWriteWordCost = 960 // 0003/0002: <= 960 [SLMP §5.2 p.59]
		l.LongCounterRead = 480     // LCN 1-480 points [MC §8.2 p.87] (long devices are 0002/0003 only [SLMP §5.2 p.37])
		l.LongTimerRead = 240       // LTN, LSTN 1-240 points [MC §8.2 p.87]
	}
	return l
}

// fx5Limits: lower of the two FX5 tables. CPU module table [FX5 §38.1 p.616-617], intelligent function module table
// [FX5 §38.1 p.620-621]; values below name the table they come from. ASCII/BIN as printed.
func fx5Limits(c DataCode) Limits {
	if c == ASCII {
		return Limits{
			ReadBits: 1792, WriteBits: 1792, // 0401/1401 0001: ASCII 1792 points, both tables [FX5 §38.1 p.616, 620]
			ReadWords: 480, WriteWords: 480, // 0000: ASCII 480 words, both tables [FX5 §38.1 p.616, 620]
			RandomRead:      96, // 0403 0000: (word + dword) x 2 <= 192, both tables [FX5 §38.1 p.617, 621]
			RandomWriteBits: 94, // 1402 0001: ASCII 94 points, both tables [FX5 §38.1 p.617, 621]
			// 1402 0000: ((word x 12) + (dword x 14)) x 2 <= 1920, both tables [FX5 §38.1 p.617, 621]
			RandomWriteWordCost: 960, RandomWriteWordW: 12, RandomWriteDWordW: 14,
		}
	}
	return Limits{
		ReadBits: 3584, WriteBits: 3584, // 0401/1401 0001: BIN 3584 points, both tables [FX5 §38.1 p.616, 620]
		ReadWords:       960, // 0401 0000: BIN 960 words, both tables [FX5 §38.1 p.616, 620]
		WriteWords:      949, // 1401 0000: BIN 960 (CPU, p.616) vs 949 (intelligent, p.620): lower [FX5 §38.1 p.620]
		RandomRead:      123, // 0403 0000: BIN 192 (CPU, p.617) vs 123 (intelligent, p.621): lower [FX5 §38.1 p.621]
		RandomWriteBits: 188, // 1402 0001: BIN 188, both tables [FX5 §38.1 p.617, 621]
		// 1402 0000 BIN: CPU word x 12 + dword x 14 <= 1920 (p.617); intelligent word x 18 + dword x 20 <= 1962 (p.621).
		// The intelligent-module formula is the stricter one for all counts (12w+14d <= 0.7 x (18w+20d) <= 1373).
		RandomWriteWordCost: 1962, RandomWriteWordW: 18, RandomWriteDWordW: 20,
	}
}
