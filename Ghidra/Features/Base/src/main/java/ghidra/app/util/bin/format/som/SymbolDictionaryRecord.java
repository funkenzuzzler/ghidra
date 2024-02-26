package ghidra.app.util.bin.format.som;

import ghidra.app.util.bin.*;

import java.io.*;
import java.util.*;

public class SymbolDictionaryRecord {
	SomHeader som;

	public static final int SYMBOL_TYPE_NULL = 0;
	public static final int SYMBOL_TYPE_ABSOLUTE = 1;
	public static final int SYMBOL_TYPE_DATA = 2;
	public static final int SYMBOL_TYPE_CODE = 3;
	public static final int SYMBOL_TYPE_PRI_PROG = 4;
	public static final int SYMBOL_TYPE_SEC_PROG = 5;
	public static final int SYMBOL_TYPE_ENTRY = 6;
	public static final int SYMBOL_TYPE_STORAGE = 7;
	public static final int SYMBOL_TYPE_STUB = 8;
	public static final int SYMBOL_TYPE_MODULE = 9;
	public static final int SYMBOL_TYPE_SYM_EXT = 10;
	public static final int SYMBOL_TYPE_ARG_EXT = 11;
	public static final int SYMBOL_TYPE_MILLICODE = 12;
	public static final int SYMBOL_TYPE_PLABEL = 13;
	public static final int SYMBOL_TYPE_OCT_DIS = 14;
	public static final int SYMBOL_TYPE_MILLI_EXT = 15;

	private boolean hidden;
	private boolean secondary_def;
	private int symbol_type;
	private int symbol_scope;
	private int check_level;
	private boolean must_qualify;
	private boolean initially_frozen;
	private boolean memory_resident;
	private boolean is_common;
	private boolean dup_common;
	private int xleast;
	private int arg_reloc;
	private int name_index = 0;
	private String name = "";
	private int qualifier_name_index = 0;
	private String qualifier_name = "";
	private boolean has_long_return;
	private boolean no_relocation;
	private int symbol_info;
	private int symbol_value;

	public SymbolDictionaryRecord(SomHeader som, int offset) throws SomException {
		this.som = som;
		BinaryReader reader = som.getReader();
		reader.setPointerIndex(offset);

		try {
			int flags1 = reader.readNextInt();
			hidden = (flags1 & 0x80000000) != 0;
			secondary_def = (flags1 & 0x40000000) != 0;
			symbol_type = (flags1 >> 24) & 0x3f;
			symbol_scope = (flags1 >> 20) & 0x0f;
			check_level = (flags1 >> 17) & 0x07;
			must_qualify = (flags1 & 0x00010000) != 0;
			initially_frozen = (flags1 & 0x00008000) != 0;
			memory_resident = (flags1 & 0x00004000) != 0;
			is_common = (flags1 & 0x00002000) != 0;
			dup_common = (flags1 & 0x00001000) != 0;
			xleast = (flags1 >> 10) & 3;
			arg_reloc = flags1 & 0x3ff;
			if (symbol_type != SYMBOL_TYPE_NULL) {
				name_index = reader.readNextInt();
				qualifier_name_index = reader.readNextInt();
				name = som.getStringfromSymbolStringArea(som, name_index);
				qualifier_name = som.getStringfromSymbolStringArea(som, qualifier_name_index);
			}
			int flags2 = reader.readNextInt();
			has_long_return = (flags2 & 0x80000000) != 0;
			no_relocation = (flags2 & 0x40000000) != 0;
			symbol_info = flags2 & 0xffffff;
			symbol_value = reader.readNextInt();
		} catch (IOException e) {
			throw new SomException(e);
		}
	}
	public String getName() {
		return name;
	}

	public int getValue() {
		return symbol_value;
	}

	public int getType() {
		return symbol_type;
	}

	public boolean isEntry() {
		switch(symbol_type) {
		case 4:
		case 5:
		case 6:
			return true;
		default:
			return false;
		}
	}

	public boolean isImport() {
		return symbol_scope < 2;
	}

	public String typeToName(int type) {
		switch (type) {
		case SYMBOL_TYPE_NULL:
			return "NULL";
		case SYMBOL_TYPE_ABSOLUTE:
			return "ABSOLUTE";
		case SYMBOL_TYPE_DATA:
			return "DATA";
		case SYMBOL_TYPE_CODE:
			return "CODE";
		case SYMBOL_TYPE_PRI_PROG:
			return "PRI_PROG";
		case SYMBOL_TYPE_SEC_PROG:
			return "SEC_PROG";
		case SYMBOL_TYPE_ENTRY:
			return "ENTRY";
		case SYMBOL_TYPE_STORAGE:
			return "STORAGE";
		case SYMBOL_TYPE_STUB:
			return "STUB";
		case SYMBOL_TYPE_MODULE:
			return "MODULE";
		case SYMBOL_TYPE_SYM_EXT:
			return "SYM_EXT";
		case SYMBOL_TYPE_ARG_EXT:
			return "ARG_EXT";
		case SYMBOL_TYPE_MILLICODE:
			return "MILLICODE";
		case SYMBOL_TYPE_PLABEL:
			return "PLABEL";
		case SYMBOL_TYPE_OCT_DIS:
			return "OCT_DIS";
		case SYMBOL_TYPE_MILLI_EXT:
			return "MILLI_EXT / ST_TDATA";
		default:
			return new String("unknown " + type);
		}
	}

	public String toString() {
		String ret;
		ret = getName() + " ";
		ret += " Type: " + typeToName(symbol_type);
		ret += " Scope: " + symbol_scope;
		ret += " CheckLevel: " + check_level;
		ret += " Value: " + symbol_value;
		ret += " Info: " + symbol_info;
		return ret;
	}

	public int getRecordSize() {
		return 20;
	}
}
