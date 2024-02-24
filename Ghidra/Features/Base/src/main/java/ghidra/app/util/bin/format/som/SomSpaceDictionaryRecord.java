package ghidra.app.util.bin.format.som;

import ghidra.app.util.bin.*;

import java.io.*;
import java.util.*;

public class SomSpaceDictionaryRecord {
	SomHeader som;

	private final String name;
	private final int name_index;
	private final boolean is_loadable;
	private final boolean is_defined;
	private final boolean is_private;
	private final boolean has_intermediate_code;
	private final boolean is_tspecific;
	private final int sort_key;
	private final int space_number;
	private final int subspace_index;
	private final int subspace_quantity;
	private final int loader_fix_index;
	private final int loader_fix_quantity;
	private final int init_pointer_index;
	private final int init_pointer_quantity;
	List <SomSubSpaceDictionaryRecord> subspaces;

	public SomSpaceDictionaryRecord(SomHeader som, int offset) throws SomException {
		this.som = som;
		BinaryReader reader = som.getReader();
		reader.setPointerIndex(offset);

		try {
			name_index = reader.readNextInt();
			name = som.getStringfromSpaceStringArea(som, name_index);
			int flags = reader.readNextInt();
			is_loadable = (flags & 0x80000000) != 0;
			is_defined = (flags & 0x40000000) != 0;
			is_private = (flags & 0x20000000) != 0;
			has_intermediate_code = (flags & 0x10000000) != 0;
			is_tspecific = (flags & 0x08000000) != 0;
			sort_key = (flags >> 8) & 0xff;
			space_number = reader.readNextInt();
			subspace_index = reader.readNextInt();
			subspace_quantity = reader.readNextInt();
			loader_fix_index = reader.readNextInt();
			loader_fix_quantity = reader.readNextInt();
			init_pointer_index = reader.readNextInt();
			init_pointer_quantity = reader.readNextInt();
			subspaces = getSubSpaceDictionaries(subspace_index, subspace_quantity);
		} catch (IOException e) {
			throw new SomException(e);
		}
	}
	public String getName() {
		return name;
	}

	public int getSubSpaceIndex() {
		return subspace_index;
	}

	public int getSubSpaceQuantity() {
		return subspace_quantity;
	}

	public int getSpace() {
		return space_number;
	}

	public String toString() {
		String ret;
		ret = getName() + " ";
		ret += " Sort: " + sort_key;
		ret += " Space: " + space_number;
		ret += " Subsp Idx: " + subspace_index;
		ret += " Subsp Cnt: " + subspace_quantity;
		ret += " LFix Idx: " + loader_fix_index;
		ret += " LFix Cnt: " + loader_fix_quantity;
		ret += " Init Pointer Idx: " + init_pointer_index;
		ret += " Init Pointer Cnt: " + init_pointer_quantity;
		return ret;
	}

	private List<SomSubSpaceDictionaryRecord> getSubSpaceDictionaries(int index, int count) throws SomException {
		List<SomSubSpaceDictionaryRecord> subspaces = new ArrayList<SomSubSpaceDictionaryRecord>();
		int offset = som.getSubSpaceLocation();

		for (int i = index; i < index + count; i++) {
			SomSubSpaceDictionaryRecord record = new SomSubSpaceDictionaryRecord(som, offset + i * 40);
			subspaces.add(record);
		}
		return subspaces;
	}

	public List <SomSubSpaceDictionaryRecord> getSubSpaces() {
		return subspaces;
	}
}
