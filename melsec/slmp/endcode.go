// SPDX-License-Identifier: Apache-2.0

package slmp

// End codes with a cited meaning (spec/05 §1-2; research/04 §3). Codes live in each module's manual, not in SLMP
// [SLMP §4.2 p.29]. No category logic here.
const (
	EndSuccess      uint16 = 0x0000 // success [SLMP §4.2 p.29]
	EndSubheader    uint16 = 0x0050 // QnU: bad command/response type in subheader [QNU-Y §5.1.4 p.63]
	EndWriteInRun   uint16 = 0x0055 // QnU: write in RUN with online change disabled [QNU-Y §5.1.4 p.63]
	EndNotHex       uint16 = 0xC050 // ASCII data not convertible to binary [IQR-ETH §3.5 p.453]
	EndWordPoints   uint16 = 0xC051 // word point count out of range [IQR-ETH §3.5 p.453]
	EndBitPoints    uint16 = 0xC052 // bit point count out of range [IQR-ETH §3.5 p.453]
	EndRandomBits   uint16 = 0xC053 // random access bit point count out of range [IQR-ETH §3.5 p.453]
	EndRandomWords  uint16 = 0xC054 // random access word/dword point count out of range [IQR-ETH §3.5 p.453]
	EndAddress      uint16 = 0xC056 // request exceeds the last address [IQR-ETH §3.5 p.453]
	EndLength       uint16 = 0xC061 // request data length mismatch [IQR-ETH §3.5 p.454]
	EndCommand      uint16 = 0xC059 // command/subcommand wrong or unsupported [IQR-ETH §3.5 p.453]
	EndDeviceRead   uint16 = 0xC05A // module cannot read the specified device [IQR-ETH §3.5 p.453]
	EndDeviceWrite  uint16 = 0xC05B // module cannot write the specified device [IQR-ETH §3.5 p.453]
	EndRequestData  uint16 = 0xC05C // request data wrong, e.g. bit access to a word device [IQR-ETH §3.5 p.453]
	EndTimeout      uint16 = 0xC05E // monitoring timer expired [IQR-ETH §3.5 p.454]
	EndDestination  uint16 = 0xC05F // request cannot be executed against the access destination [IQR-ETH §3.5 p.454]
	EndBitRequest   uint16 = 0xC060 // bit-device request details wrong [IQR-ETH §3.5 p.454]
	EndModeMismatch uint16 = 0xC06F // ASCII/binary mismatch: logged, no response [QNU-Y §5.1.4 p.63-64; FX5 §47.1 p.840]
	EndPassword     uint16 = 0xC200 // remote password wrong [IQR-ETH §3.5 p.458]
	EndLocked       uint16 = 0xC201 // port in remote-password locked state [IQR-ETH §3.5 p.458]
	EndOtherDevice  uint16 = 0xC204 // unlock/lock from a different device than the one that unlocked [IQR-ETH §3.5 p.459]
	EndDeviceNo     uint16 = 0x4030 // device not supported [IQR-CPU §34.4 p.542]
	EndDeviceRange  uint16 = 0x4031 // device number out of range / device unsupported [IQR-CPU §34.4 p.542]
	EndDeviceMod    uint16 = 0x4032 // bad device modification, or TS/TC/SS/SC/CS/CC in random access (word) [IQR-CPU §34.4 p.542]
)
