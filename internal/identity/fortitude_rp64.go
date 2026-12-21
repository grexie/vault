package identity

import (
	"encoding/binary"
	"math/bits"
)

// Goldilocks prime field: p = 2^64 - 2^32 + 1 = 0xffffffff00000001.
// Matches winter-crypto 0.13.1 BaseElement and fort-zk/src/hash.rs bit-for-bit.
const (
	goldilocksP   uint64 = 0xffffffff00000001
	goldilocksEps uint64 = 0xffffffff // 2^32 - 1 = 2^64 mod p
	rp64Width     int    = 12
	rp64RateStart int    = 4
	rp64RateWidth int    = 8
	rp64Rounds    int    = 7
	capSpendPK    uint64 = 0x101
)

// rp64MDSRow0 is the first row of the circulant Rescue-Prime MDS matrix from winter-crypto 0.13.1.
var rp64MDSRow0 = [rp64Width]uint64{7, 23, 8, 26, 13, 10, 9, 7, 6, 22, 21, 8}

// rp64ARK1 and rp64ARK2 are the verbatim 7-round constants from winter-crypto 0.13.1 rp64_256/mod.rs.
var rp64ARK1 = [rp64Rounds][rp64Width]uint64{
	{
		13917550007135091859, 16002276252647722320, 4729924423368391595, 10059693067827680263,
		9804807372516189948, 15666751576116384237, 10150587679474953119, 13627942357577414247,
		2323786301545403792, 615170742765998613, 8870655212817778103, 10534167191270683080,
	},
	{
		14572151513649018290, 9445470642301863087, 6565801926598404534, 12667566692985038975,
		7193782419267459720, 11874811971940314298, 17906868010477466257, 1237247437760523561,
		6829882458376718831, 2140011966759485221, 1624379354686052121, 50954653459374206,
	},
	{
		16288075653722020941, 13294924199301620952, 13370596140726871456, 611533288599636281,
		12865221627554828747, 12269498015480242943, 8230863118714645896, 13466591048726906480,
		10176988631229240256, 14951460136371189405, 5882405912332577353, 18125144098115032453,
	},
	{
		6076976409066920174, 7466617867456719866, 5509452692963105675, 14692460717212261752,
		12980373618703329746, 1361187191725412610, 6093955025012408881, 5110883082899748359,
		8578179704817414083, 9311749071195681469, 16965242536774914613, 5747454353875601040,
	},
	{
		13684212076160345083, 19445754899749561, 16618768069125744845, 278225951958825090,
		4997246680116830377, 782614868534172852, 16423767594935000044, 9990984633405879434,
		16757120847103156641, 2103861168279461168, 16018697163142305052, 6479823382130993799,
	},
	{
		13957683526597936825, 9702819874074407511, 18357323897135139931, 3029452444431245019,
		1809322684009991117, 12459356450895788575, 11985094908667810946, 12868806590346066108,
		7872185587893926881, 10694372443883124306, 8644995046789277522, 1422920069067375692,
	},
	{
		17619517835351328008, 6173683530634627901, 15061027706054897896, 4503753322633415655,
		11538516425871008333, 12777459872202073891, 17842814708228807409, 13441695826912633916,
		5950710620243434509, 17040450522225825296, 8787650312632423701, 7431110942091427450,
	},
}

var rp64ARK2 = [rp64Rounds][rp64Width]uint64{
	{
		7989257206380839449, 8639509123020237648, 6488561830509603695, 5519169995467998761,
		2972173318556248829, 14899875358187389787, 14160104549881494022, 5969738169680657501,
		5116050734813646528, 12120002089437618419, 17404470791907152876, 2718166276419445724,
	},
	{
		2485377440770793394, 14358936485713564605, 3327012975585973824, 6001912612374303716,
		17419159457659073951, 11810720562576658327, 14802512641816370470, 751963320628219432,
		9410455736958787393, 16405548341306967018, 6867376949398252373, 13982182448213113532,
	},
	{
		10436926105997283389, 13237521312283579132, 668335841375552722, 2385521647573044240,
		3874694023045931809, 12952434030222726182, 1972984540857058687, 14000313505684510403,
		976377933822676506, 8407002393718726702, 338785660775650958, 4208211193539481671,
	},
	{
		2284392243703840734, 4500504737691218932, 3976085877224857941, 2603294837319327956,
		5760259105023371034, 2911579958858769248, 18415938932239013434, 7063156700464743997,
		16626114991069403630, 163485390956217960, 11596043559919659130, 2976841507452846995,
	},
	{
		15090073748392700862, 3496786927732034743, 8646735362535504000, 2460088694130347125,
		3944675034557577794, 14781700518249159275, 2857749437648203959, 8505429584078195973,
		18008150643764164736, 720176627102578275, 7038653538629322181, 8849746187975356582,
	},
	{
		17427790390280348710, 1159544160012040055, 17946663256456930598, 6338793524502945410,
		17715539080731926288, 4208940652334891422, 12386490721239135719, 10010817080957769535,
		5566101162185411405, 12520146553271266365, 4972547404153988943, 5597076522138709717,
	},
	{
		18338863478027005376, 115128380230345639, 4427489889653730058, 10890727269603281956,
		7094492770210294530, 7345573238864544283, 6834103517673002336, 14002814950696095900,
		15939230865809555943, 12717309295554119359, 4130723396860574906, 7706153020203677238,
	},
}

func gfCanon(x uint64) uint64 {
	if x >= goldilocksP {
		return x - goldilocksP
	}
	return x
}

func gfAdd(a, b uint64) uint64 {
	sum, c := bits.Add64(a, b, 0)
	if c != 0 || sum >= goldilocksP {
		sum -= goldilocksP
	}
	return sum
}

func gfSub(a, b uint64) uint64 {
	diff, borrow := bits.Sub64(a, b, 0)
	if borrow != 0 {
		diff += goldilocksP
	}
	return diff
}

// gfMul reduces a 128-bit product (hi:lo) modulo p = 2^64 - 2^32 + 1.
// Uses identities: 2^64 ≡ 2^32 - 1 (mod p), 2^96 ≡ -1 (mod p).
func gfMul(a, b uint64) uint64 {
	hi, lo := bits.Mul64(a, b)
	// Split hi into hiLo (bits 0..31) and hiHi (bits 32..63).
	hiLo := hi & 0xffffffff
	hiHi := hi >> 32
	// lo - hiHi (mod p)
	t0, borrow := bits.Sub64(lo, hiHi, 0)
	if borrow != 0 {
		t0 -= goldilocksEps
	}
	// hiLo * (2^32 - 1) fits in 64 bits because (2^32-1)^2 < 2^64.
	t1 := (hiLo << 32) - hiLo
	sum, carry := bits.Add64(t0, t1, 0)
	if carry != 0 {
		sum += goldilocksEps
	}
	return gfCanon(sum)
}

func gfSqr(a uint64) uint64 {
	return gfMul(a, a)
}

func gfExp7(x uint64) uint64 {
	x2 := gfSqr(x)
	x3 := gfMul(x2, x)
	x4 := gfSqr(x2)
	return gfMul(x4, x3)
}

func gfExpAcc(base, tail uint64, n int) uint64 {
	res := base
	for i := 0; i < n; i++ {
		res = gfSqr(res)
	}
	return gfMul(res, tail)
}

// gfInvSbox computes x^10540996611094048183 matching winter-crypto 0.13.1 apply_inv_sbox.
func gfInvSbox(x uint64) uint64 {
	t1 := gfSqr(x)
	t2 := gfSqr(t1)
	t3 := gfExpAcc(t2, t2, 3)
	t4 := gfExpAcc(t3, t3, 6)
	t5 := gfExpAcc(t4, t4, 12)
	t6 := gfExpAcc(t5, t3, 6)
	t7 := gfExpAcc(t6, t6, 31)
	a := gfSqr(gfSqr(gfMul(gfSqr(t7), t6)))
	b := gfMul(gfMul(t1, t2), x)
	return gfMul(a, b)
}

func rp64ApplyMDS(state *[rp64Width]uint64) {
	var out [rp64Width]uint64
	for r := 0; r < rp64Width; r++ {
		var acc uint64
		for c := 0; c < rp64Width; c++ {
			idx := (c - r + rp64Width) % rp64Width
			acc = gfAdd(acc, gfMul(rp64MDSRow0[idx], state[c]))
		}
		out[r] = acc
	}
	*state = out
}

func rp64AddConstants(state *[rp64Width]uint64, ark *[rp64Width]uint64) {
	for i := 0; i < rp64Width; i++ {
		state[i] = gfAdd(state[i], ark[i])
	}
}

func rp64ApplyPermutation(state *[rp64Width]uint64) {
	for r := 0; r < rp64Rounds; r++ {
		for i := 0; i < rp64Width; i++ {
			state[i] = gfExp7(state[i])
		}
		rp64ApplyMDS(state)
		rp64AddConstants(state, &rp64ARK1[r])

		for i := 0; i < rp64Width; i++ {
			state[i] = gfInvSbox(state[i])
		}
		rp64ApplyMDS(state)
		rp64AddConstants(state, &rp64ARK2[r])
	}
}

func rp64HashElements(elems []uint64) [4]uint64 {
	var state [rp64Width]uint64
	state[0] = gfCanon(uint64(len(elems)))
	i := 0
	for _, el := range elems {
		state[rp64RateStart+i] = gfAdd(state[rp64RateStart+i], gfCanon(el))
		i++
		if i == rp64RateWidth {
			rp64ApplyPermutation(&state)
			i = 0
		}
	}
	if i > 0 {
		rp64ApplyPermutation(&state)
	}
	return [4]uint64{state[4], state[5], state[6], state[7]}
}

// fortHashBytesToFelts matches fort_zk::hash::hash_bytes_to_felts exactly:
// packs bytes into [len(bytes), u32_le(chunk0), u32_le(chunk1), ...] and applies Rp64_256::hash_elements.
func fortHashBytesToFelts(b []byte) [4]uint64 {
	n := 1 + (len(b)+3)/4
	elems := make([]uint64, 0, n)
	elems = append(elems, uint64(len(b)))
	for off := 0; off < len(b); off += 4 {
		var buf [4]byte
		copy(buf[:], b[off:])
		elems = append(elems, uint64(binary.LittleEndian.Uint32(buf[:])))
	}
	return rp64HashElements(elems)
}

func rp64Hash8(cap0 uint64, rate [8]uint64) [4]uint64 {
	var state [rp64Width]uint64
	state[0] = gfCanon(cap0)
	for i := 0; i < 8; i++ {
		state[rp64RateStart+i] = gfCanon(rate[i])
	}
	rp64ApplyPermutation(&state)
	return [4]uint64{state[4], state[5], state[6], state[7]}
}

// fortDeriveSpendPK matches fort_zk::hash::derive_spend_pk_bytes bit-for-bit.
func fortDeriveSpendPK(spendKey [32]byte) [32]byte {
	sk := fortHashBytesToFelts(spendKey[:])
	spk := rp64Hash8(capSpendPK, [8]uint64{sk[0], sk[1], sk[2], sk[3], 0, 0, 0, 0})
	var out [32]byte
	for i := 0; i < 4; i++ {
		binary.LittleEndian.PutUint64(out[i*8:(i+1)*8], spk[i])
	}
	return out
}

// fortIsCanonicalGoldilocksBytes32 checks that b is 32 bytes and every 64-bit LE lane is < p.
func fortIsCanonicalGoldilocksBytes32(b []byte) bool {
	if len(b) != 32 {
		return false
	}
	for i := 0; i < 4; i++ {
		if binary.LittleEndian.Uint64(b[i*8:(i+1)*8]) >= goldilocksP {
			return false
		}
	}
	return true
}
