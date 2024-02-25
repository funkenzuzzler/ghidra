package ghidra.app.util.bin.format.som;

import ghidra.app.util.bin.*;
import java.io.*;
import java.util.*;

public class SomSubSpaceDictionaryRecord {
	SomHeader som;

	private final String name;
	private final int space_index;
	private final int access_control_bits;
	private final boolean memory_resident;
	private final boolean dup_common;
	private final boolean is_common;
	private final boolean is_loadable;
	private final int quadrant;
	private final boolean initially_frozen;
	private final boolean is_first;
	private final boolean code_only;
	private final int sort_key;
	private final boolean replicate_init;
	private final boolean continuation;
	private final boolean is_tspecific;
	private final int file_loc_init_value;
	private final int initialization_length;
	private final int subspace_start;
	private final int subspace_length;
	private final int name_index;
	private final int fixup_request_index;
	private final int fixup_request_quantity;

	public SomSubSpaceDictionaryRecord(SomHeader som, int offset) throws SomException {
		this.som = som;
		BinaryReader reader = som.getReader();
		reader.setPointerIndex(offset);

		try {
			space_index = reader.readNextInt();
			int flags = reader.readNextInt();
			access_control_bits = (flags >> 25) & 0x7f;
			memory_resident = ( flags & 0x01000000) != 0;
			dup_common =       (flags & 0x00800000) != 0;
			is_common =        (flags & 0x00400000) != 0;
			is_loadable =      (flags & 0x00200000) != 0;
			quadrant =         (flags >> 19) & 3;
			initially_frozen = (flags & 0x00040000) != 0;
			is_first         = (flags & 0x00020000) != 0;
			code_only        = (flags & 0x00010000) != 0;
			sort_key         = (flags >> 8) & 0xff;
			replicate_init   = (flags & 0x00000080) != 0;
			continuation     = (flags & 0x00000040) != 0;
			is_tspecific     = (flags & 0x00000020) != 0;
			file_loc_init_value = reader.readNextInt();
			initialization_length = reader.readNextInt();
			subspace_start = reader.readNextInt();
			subspace_length = reader.readNextInt();
			reader.readNextInt();
			name_index = reader.readNextInt();
			name = som.getStringfromSpaceStringArea(som, name_index);
			fixup_request_index = reader.readNextInt();
			fixup_request_quantity = reader.readNextInt();
		} catch (IOException e) {
			throw new SomException(e);
		}
	}
	public String getName() {
		return name;
	}

	public boolean isLoadable() {
		return is_loadable;
	}

	public int initializationLength() {
		return initialization_length;
	}

	public int initializationOffset() {
		return file_loc_init_value;
	}

	public int subSpaceStart() {
		return subspace_start;
	}

	public int subSpaceLength() {
		return subspace_length;
	}

	public int getQuadrant() {
		return quadrant;
	}

	public boolean isReadable() {
		return true;
	}

	public boolean isWritable() {
		switch (access_control_bits >> 4) {
		case 1:
		case 3:
			return true;
		default:
			return false;
		}
	}

	public boolean isExecutable() {
		return (access_control_bits >> 4) > 1;
	}

	public String toString() {
		String ret;
		ret = getName() + " ";
		ret +=  "Name: " + name_index;
//		ret += " Sort: " + sort_key;
		ret += " Acc: " + access_control_bits;
		ret += " Load: " + is_loadable;
//		ret += " Cont: " + continuation;
		ret += " Quadrant: " + quadrant;
		ret += " FileLoc: " + file_loc_init_value;
		ret += " InitLength: " + initialization_length;
		ret += " SubStart: " + subspace_start;
		ret += " SubLength: " + subspace_length;
		ret += " FixIdx: " + fixup_request_index;
		ret += " FixCnt: " + fixup_request_quantity;
		return ret;
	}
}
