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
package ghidra.app.util.bin.format.som;

import java.io.IOException;
import java.util.*;
import java.util.function.Consumer;

import ghidra.app.util.bin.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.*;
import ghidra.util.Msg;
import ghidra.util.exception.AssertException;
import ghidra.util.exception.NotFoundException;

/**
 * A class to represent the Executable and Linking Format (ELF)
 * header and specification.
 */
public class SomHeader implements StructConverter {
	private Structure headerStructure;
	private final ByteProvider provider; // original byte provider
	private final BinaryReader reader; // unlimited reader
	private Consumer<String> errorConsumer;

	private List<SomSpaceDictionaryRecord> spaces;
	private List<SymbolDictionaryRecord> symbols;

	private final short system_id;
	private final short a_magic;
	private final int version_id;
	private final int file_time_secs;
	private final int file_time_nsecs;
	private final int entry_space;
	private final int entry_subspace;
	private final int entry_offset;
	private final int aux_header_location;
	private final int aux_header_size;
	private final int som_length;
	private final int presumed_dp;
	private final int space_location;
	private final int space_total;
	private final int subspace_location;
	private final int subspace_total;
	private final int loader_fixup_location;
	private final int loader_fixup_total;
	private final int space_strings_location;
	private final int space_strings_size;
	private final int init_array_location;
	private final int init_array_total;
	private final int compiler_location;
	private final int compiler_total;
	private final int symbol_location;
	private final int symbol_total;
	private final int fixup_request_location;
	private final int fixup_request_total;
	private final int symbol_strings_location;
	private final int symbol_strings_size;
	private final int unloadable_sp_location;
	private final int unloadable_sp_size;
	private final int checksum;

	private boolean parsed = false;

	public SomHeader(ByteProvider provider, Consumer<String> errorConsumer) throws SomException {
		this.provider = provider;
		this.errorConsumer = errorConsumer != null ? errorConsumer : msg -> {
			/* no logging if errorConsumer was null */
		};

		try {
			 reader = new BinaryReader(new UnlimitedByteProviderWrapper(provider), false);
			 system_id = reader.readNextShort();
			 a_magic = reader.readNextShort();
			 version_id = reader.readNextInt();
			 file_time_secs = reader.readNextInt();
			 file_time_nsecs = reader.readNextInt();
			 entry_space = reader.readNextInt();
			 entry_subspace = reader.readNextInt();
			 entry_offset = reader.readNextInt();
			 aux_header_location = reader.readNextInt();
			 aux_header_size = reader.readNextInt();
			 som_length = reader.readNextInt();
			 presumed_dp = reader.readNextInt();
			 space_location = reader.readNextInt();
			 space_total = reader.readNextInt();
			 subspace_location = reader.readNextInt();
			 subspace_total = reader.readNextInt();
			 loader_fixup_location = reader.readNextInt();
			 loader_fixup_total = reader.readNextInt();
			 space_strings_location = reader.readNextInt();
			 space_strings_size = reader.readNextInt();
			 init_array_location = reader.readNextInt();
			 init_array_total = reader.readNextInt();
			 compiler_location = reader.readNextInt();
			 compiler_total = reader.readNextInt();
			 symbol_location = reader.readNextInt();
			 symbol_total = reader.readNextInt();
			 fixup_request_location = reader.readNextInt();
			 fixup_request_total = reader.readNextInt();
			 symbol_strings_location = reader.readNextInt();
			 symbol_strings_size = reader.readNextInt();
			 unloadable_sp_location = reader.readNextInt();
			 unloadable_sp_size = reader.readNextInt();
			 checksum = reader.readNextInt();

			 switch (system_id) {
			 case SomConstants.SOM_SYSTEM_ID_PARISC10:
			 case SomConstants.SOM_SYSTEM_ID_PARISC11:
			 case SomConstants.SOM_SYSTEM_ID_PARISC20:
				 break;
			 default:
				 throw new SomException("Unknown SOM type.");
			 }

			 switch (a_magic) {
			 case SomConstants.SOM_A_MAGIC_EXECUTABLE_LIBRARY:
			 case SomConstants.SOM_A_MAGIC_RELOCATABLE:
			 case SomConstants.SOM_A_MAGIC_NON_SHAREABLE_EXECUTABLE:
			 case SomConstants.SOM_A_MAGIC_NON_SHAREABLE_SHARABLE_EXECUTABLE:
			 case SomConstants.SOM_A_MAGIC_SHARABLE_DEMAND_LOADABLE_EXECUTABLE:
			 case SomConstants.SOM_A_MAGIC_DYNAMIC_LOAD_LIBRARY:
			 case SomConstants.SOM_A_MAGIC_SHARED_LIBRARY:
			 case SomConstants.SOM_A_MAGIC_RELOCATABLE_SOM_LIBRARY:
				 break;
			 default:
				 throw new SomException("Unknown magic.");
			 }
		}

		catch (IOException e) {
			throw new SomException(e);
		}
	}

	public ByteProvider getByteProvider() {
		return provider;
	}

	void logError(String msg) {
		errorConsumer.accept(msg);
	}

	public String getMachineName() {
		return "HPPA";
	}

	public String getFlags() {
		return Integer.toString(0);
	}

	@Override
	public DataType toDataType() {
		if (headerStructure != null) {
			return headerStructure;
		}
		String name = "Som32_hdr";
		headerStructure = new StructureDataType(new CategoryPath("/SOM"), name, 0);
		headerStructure.add(BYTE, "e_ident_magic_num", null);
				return headerStructure;
	}

	public BinaryReader getReader() {
		return reader;
	}

	public int getSpaceDictionaryRecordCount() {
		return space_total;
	}

	public int getSpaceDictionaryOffset() {
		return space_location;
	}

	public int getSpaceStringsLocation() {
		return space_strings_location;
	}

	public int getSpaceStringsSize() {
		return space_strings_size;
	}

	public int getSubSpaceLocation() {
		return subspace_location;
	}

	public int getSubSpaceTotal() {
		return subspace_total;
	}

	public int getSymbolStringsLocation() {
		return symbol_strings_location;
	}

	public int getSymbolStringsSize() {
		return symbol_strings_size;
	}

	public List<SomSpaceDictionaryRecord> getSpaces() {
		return spaces;
	}

	public int getSymbolLocation() {
		return symbol_location;
	}

	public int getSymbolSize() {
		return symbol_total;
	}

	public List<SymbolDictionaryRecord> getSymbols() {
		return symbols;
	}
	public String getStringfromSpaceStringArea(SomHeader som, int offset) throws SomException {
		try {
			if (offset > getSpaceStringsSize()) {
				throw new SomException("Space string outside of Space string area: "
						+ offset + " max: " + getSpaceStringsSize());
			}
			offset += getSpaceStringsLocation();
			return reader.readAsciiString(offset);
		} catch(IOException e) {
			throw new SomException(e);
		}
	}

	public String getStringfromSymbolStringArea(SomHeader som, int offset) throws SomException {
		try {
			if (offset > getSymbolStringsSize()) {
				throw new SomException("Symbol string outside of Symbol string area: "
						+ offset + " max: " + getSymbolStringsSize());
			}
			offset += getSymbolStringsLocation();
			return reader.readAsciiString(offset);
		} catch(IOException e) {
			throw new SomException(e);
		}
	}

	private void getSpaceDictionaries() throws SomException {

		int count = getSpaceDictionaryRecordCount();
		int offset = getSpaceDictionaryOffset();

		spaces = new ArrayList<SomSpaceDictionaryRecord>();
		for (int i = 0; i < count; i++) {
			SomSpaceDictionaryRecord record = new SomSpaceDictionaryRecord(this, offset);
			spaces.add(record);
			offset += 36;
		}
	}

	private void getSymbolDictionaries() throws SomException {
		symbols = new ArrayList<SymbolDictionaryRecord>();
		int start = getSymbolLocation();
		int count = getSymbolSize() * 20;

		for (int pos = start; pos < start + count;) {
			SymbolDictionaryRecord record = new SymbolDictionaryRecord(this, pos);
			symbols.add(record);
			pos += record.getRecordSize();
		}
	}

	public int getEntry() {
		return entry_offset & ~3;
	}

	public void parse() throws IOException {
		if (reader == null) {
			throw new IOException("ELF binary reader is null!");
		}
		if (parsed) {
			return;
		}
		try {
			getSpaceDictionaries();
			getSymbolDictionaries();
		} catch(SomException e) {
			throw new IOException(e.getMessage());
		}
		parsed = true;
	}

}
