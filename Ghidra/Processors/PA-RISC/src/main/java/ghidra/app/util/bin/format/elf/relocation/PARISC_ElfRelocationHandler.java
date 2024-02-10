/* ###
 * IP: GHIDRA
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 * 
 *      http://www.apache.org/licenses/LICENSE-2.0
 * 
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package ghidra.app.util.bin.format.elf.relocation;

import ghidra.app.util.bin.format.elf.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.*;
import ghidra.util.exception.NotFoundException;
import ghidra.program.model.reloc.Relocation.Status;
import ghidra.program.model.reloc.RelocationResult;
import ghidra.util.Msg;

public class PARISC_ElfRelocationHandler extends ElfRelocationHandler {

	@Override
	public boolean canRelocate(ElfHeader elf) {
		return elf.e_machine() == ElfConstants.EM_PARISC;
	}

	private long RND(long x)
	{
		return ((x + 0x1000) & ~0x1fff);
	}

	private  long R(long x)
	{
		return x & 0x7ff;
	}

	private long L(long x)
	{
		return x & 0xfffff800;
	}

	private long LR(long x, long addend)
	{
		return L(x + RND(addend));
	}

	private long RR(long x, long addend)
	{
		return R(x + RND(addend)) + (addend - RND(addend));
	}
	@Override
	public RelocationResult relocate(ElfRelocationContext elfRelocationContext, ElfRelocation relocation,
			Address relocationAddress) throws MemoryAccessException, NotFoundException {

		ElfHeader elf = elfRelocationContext.getElfHeader();
		if (elf.e_machine() != ElfConstants.EM_PARISC) {
			return RelocationResult.SKIPPED;
		}

		Program program = elfRelocationContext.getProgram();

		Memory memory = program.getMemory();

		int type = relocation.getType();
		if (type == PARISC_ElfRelocationConstants.R_PARISC_NONE) {
			return RelocationResult.SKIPPED;
		}
		int symbolIndex = relocation.getSymbolIndex();

		long addend = relocation.getAddend(); // will be 0 for REL case

		ElfSymbol sym = elfRelocationContext.getSymbol(symbolIndex);
		String symbolName = sym.getNameAsString();
		int symbolValue = (int)elfRelocationContext.getSymbolValue(sym);
		long offset = (int) relocationAddress.getOffset();
		int insn, insn2, orivalue = symbolValue;

		switch (type) {
			case PARISC_ElfRelocationConstants.R_PARISC_DIR14DR:
				// Load/Store DoubleWord(3)
				symbolValue = (int)RR(symbolValue, addend);
				insn = memory.getInt(relocationAddress);
				insn &= ~0x3ff1;
				insn |= (symbolValue >> 13) & 1;		// a
				insn |= (symbolValue << 1) & 0x3ff0;		// b
				memory.setInt(relocationAddress, insn);
				break;

			case PARISC_ElfRelocationConstants.R_PARISC_DIR14R:
				// Load/Store (1)
				symbolValue = (int)RR(symbolValue, addend);
				insn = memory.getInt(relocationAddress);
				insn2 = insn;
				insn &= ~0x3fff;
				insn |= (symbolValue >> 13) & 1;		// a
				insn |= (symbolValue << 1) & 0x3ffe;		// b
				memory.setInt(relocationAddress, insn);
				Msg.debug(this,
					  Long.toHexString(relocationAddress.getOffset())
					  + " ori insn: " + Integer.toHexString(insn2)
					  + " new insn: " + Integer.toHexString(insn)
					  + " orisymbolValue: " + Long.toHexString(orivalue)
					  + " addend: " + Long.toHexString(addend)
					  + " new target: " + Long.toHexString(symbolValue));
					break;

			case PARISC_ElfRelocationConstants.R_PARISC_DIR17R:
				// Branch External (19)
				symbolValue = (int)RR(symbolValue, addend);
				insn = memory.getInt(relocationAddress);
				insn &= ~0x1f1ffd;
				insn |= (symbolValue >> 18) & 1;		// a
				insn |= (symbolValue >> 10) & 0x4;		// c
				insn |= (symbolValue << 1) & 0x1ff8;		// d
					insn |= (symbolValue << 3) & 0x1f0000;		// b
					memory.setInt(relocationAddress, insn);
				break;

			case PARISC_ElfRelocationConstants.R_PARISC_DIR21L:
				// Long Immediate (7)
				symbolValue = (int)LR(symbolValue, addend);
				insn = memory.getInt(relocationAddress);
				insn &= ~0x001fffff;
				insn |= (symbolValue >> 31) & 1;		// a
				insn |= (symbolValue >> 19) & 0xffe;		// b
				insn |= (symbolValue << 1) & 0x3000;		// e
				insn |= (symbolValue << 3) & 0x1f0000;		// d
				insn |= (symbolValue >> 4) & 0xc000;		// c
				memory.setInt(relocationAddress, insn);
				break;

			case PARISC_ElfRelocationConstants.R_PARISC_DIR64:
				symbolValue += addend;
				memory.setLong(relocationAddress, (long)symbolValue);
				break;

			default: {
				markAsUnhandled(program, relocationAddress, type, symbolIndex, symbolName,
					elfRelocationContext.getLog());
				return RelocationResult.UNSUPPORTED;
			}
		}
		return new RelocationResult(Status.APPLIED, 4);
	}
}
