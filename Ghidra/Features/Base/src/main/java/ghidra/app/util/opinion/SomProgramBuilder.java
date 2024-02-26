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
package ghidra.app.util.opinion;

import java.io.*;
import java.math.BigInteger;
import java.nio.file.AccessMode;
import java.text.NumberFormat;
import java.util.*;

import org.apache.commons.lang3.StringUtils;

import ghidra.app.cmd.label.SetLabelPrimaryCmd;
import ghidra.app.util.*;
import ghidra.app.util.bin.*;
import ghidra.app.util.bin.format.MemoryLoadable;
import ghidra.app.util.bin.format.elf.ElfHeader;
import ghidra.app.util.bin.format.omf.OmfSegmentHeader.SectionStream;
import ghidra.app.util.bin.format.som.SomException;
import ghidra.app.util.bin.format.som.SomHeader;
import ghidra.app.util.bin.format.som.SomSpaceDictionaryRecord;
import ghidra.app.util.bin.format.som.SomSubSpaceDictionaryRecord;
import ghidra.app.util.bin.format.som.SymbolDictionaryRecord;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.Application;
import ghidra.framework.options.Options;
import ghidra.framework.store.LockException;
import ghidra.program.database.mem.FileBytes;
import ghidra.program.database.register.AddressRangeObjectMap;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.data.Array;
import ghidra.program.model.data.DataUtilities.ClearDataMode;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.reloc.*;
import ghidra.program.model.reloc.Relocation.Status;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.model.symbol.*;
import ghidra.program.model.util.AddressSetPropertyMap;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.program.util.ExternalSymbolResolver;
import ghidra.util.*;
import ghidra.util.datastruct.*;
import ghidra.util.exception.*;
import ghidra.util.task.TaskMonitor;
import utilities.util.FileUtilities;

class SomProgramBuilder extends MemorySectionResolver {
	public static final String BLOCK_SOURCE_NAME = "Som Loader";
	private MessageLog log;

	private SomHeader som;
	private Listing listing;
	private Memory memory;
	private FileBytes fileBytes;

	protected SomProgramBuilder(SomHeader som, Program program, List<Option> options, MessageLog log) {
		super(program);
		this.som = som;
		this.log = log;
		memory = program.getMemory();
	}
	//@Override
	public void log(String msg) {
		log.appendMsg(msg);
	}

	//@Override
	public void log(Throwable t) {
		log.appendException(t);
	}

	private void createFileBytes(ByteProvider byteProvider, TaskMonitor monitor)
			throws IOException, CancelledException {
		monitor.setMessage("Loading FileBytes...");
		try (InputStream fileIn = byteProvider.getInputStream(0);
				MonitoredInputStream mis = new MonitoredInputStream(fileIn, monitor)) {
			// Indicate that cleanup is not neccessary for cancelled import operation.
			mis.setCleanupOnCancel(false);
			fileBytes = program.getMemory()
					.createFileBytes(byteProvider.getName(), 0, byteProvider.length(), mis,
						monitor);
		}
	}

	@Override
	protected MemoryBlock createInitializedBlock(MemoryLoadable loadable, boolean isOverlay,
			String name, Address start, long fileOffset, long dataLength, String comment, boolean r,
			boolean w, boolean x, TaskMonitor monitor)
			throws IOException, AddressOverflowException, CancelledException {
		MemoryBlock block = null;
		try {
			block = MemoryBlockUtils.createInitializedBlock(program, isOverlay, name, start,
				fileBytes, fileOffset, dataLength, comment, BLOCK_SOURCE_NAME, r, w, x,
				log);
		}
		finally {
			if (block == null) {
				Address end = start.addNoWrap(dataLength - 1);
				log("Unexpected SOM memory block load conflict when creating '" + name + "' at " +
					start.toString(true) + "-" + end.toString(true));
			}
		}
		return block;
	}

	@Override
	protected MemoryBlock createUninitializedBlock(MemoryLoadable loadable, boolean isOverlay,
			String name, Address start, long dataLength, String comment, boolean r, boolean w,
			boolean x) throws IOException, AddressOverflowException {

		return MemoryBlockUtils.createUninitializedBlock(program, isOverlay, name, start,
			dataLength, comment, BLOCK_SOURCE_NAME, r, w, x, log);
	}


	private void addSpaceBlocks() throws IOException {
		for (SomSpaceDictionaryRecord space : som.getSpaces()) {
			for (SomSubSpaceDictionaryRecord subspace : space.getSubSpaces()) {
				if (subspace.subSpaceLength() == 0 || !subspace.isLoadable()) {
					continue;
				}
				int start = subspace.subSpaceStart();
				int len = subspace.subSpaceLength();
				int fileoffset = subspace.initializationOffset();
				int filelen = subspace.initializationLength();
				String name = subspace.getName();
				boolean r = subspace.isReadable();
				boolean w = subspace.isWritable();
				boolean x = subspace.isExecutable();
				Address addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(start);
				try {
					if (filelen > 0) {
						MemoryBlockUtils.createInitializedBlock(program, false, name, addr, fileBytes, fileoffset,
								filelen, "", BLOCK_SOURCE_NAME, r, w, x, log);
					} else {
						MemoryBlockUtils.createUninitializedBlock(program, false, name, addr, len, "",
								BLOCK_SOURCE_NAME, r, w, x, log);
					}
				} catch (AddressOverflowException e) {
					throw new IOException(e.getMessage());
				}
			}
		}
	}

	private String getEscapedSymbolName(String name) {
		// Do not preclude use of UTF8 strings
		StringBuilder escapedBuf = new StringBuilder();
		name.codePoints().forEach(cp -> {
			if (cp < 0x20) {
				// Format as ^Control character for consistency with readelf
				cp += 0x40; // get ASCII control character, starts with ^@
				escapedBuf.append('^');
				escapedBuf.appendCodePoint(cp);
			}
			else if (cp == 0x7F) {
				// Format as ^? character for consistency with readelf
				escapedBuf.append("^?");
			}
			else {
				// Assume valid code point
				escapedBuf.appendCodePoint(cp);
			}
		});
		return escapedBuf.toString();
	}

	private void addSymbols() {
		for (SymbolDictionaryRecord symbol: som.getSymbols()) {
			int value = symbol.getValue();
			Address addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(value & ~3);
			String name = symbol.getName();
			SymbolTable symbolTable = program.getSymbolTable();

			if (SymbolUtilities.containsInvalidChars(name)) {
				String escapedName = getEscapedSymbolName(name);
				log("Unsupported symbol name has been escaped: \"" + escapedName + "\"");
				name = escapedName;
			}

			try {
				switch (symbol.getType()) {
				case SymbolDictionaryRecord.SYMBOL_TYPE_ABSOLUTE:
					try {
						program.getEquateTable().createEquate(name, addr.getOffset());
					} catch(DuplicateNameException e) {
						// ignore
					}
					break;
				case SymbolDictionaryRecord.SYMBOL_TYPE_CODE:
				case SymbolDictionaryRecord.SYMBOL_TYPE_DATA:
				case SymbolDictionaryRecord.SYMBOL_TYPE_PLABEL:
				case SymbolDictionaryRecord.SYMBOL_TYPE_MILLICODE:
					symbolTable.createLabel(addr, name, SourceType.IMPORTED);
					break;
				case SymbolDictionaryRecord.SYMBOL_TYPE_ENTRY:
				case SymbolDictionaryRecord.SYMBOL_TYPE_PRI_PROG:
				case SymbolDictionaryRecord.SYMBOL_TYPE_SEC_PROG:
				case SymbolDictionaryRecord.SYMBOL_TYPE_STUB:
					symbolTable.createLabel(addr, name, SourceType.IMPORTED);
					program.getSymbolTable().addExternalEntryPoint(addr);
					Function existingFunction = program.getFunctionManager().getFunctionAt(addr);
					if (existingFunction == null) {
						createOneByteFunction(null, addr, false);
					}
					break;
				default:
					break;
				}
			} catch (InvalidInputException e) {
				log("failed to add symbol " + name);
			}
		}
	}

	private Function createOneByteFunction(String name, Address address, boolean isEntry) {
		Function function = null;

		try {
			if (isEntry) {
				program.getSymbolTable().addExternalEntryPoint(address);
			}
			if (StringUtils.isEmpty(name)) {
				name = null;
			}
			FunctionManager functionMgr = program.getFunctionManager();
			function = functionMgr.getFunctionAt(address);
			if (function == null) {
				function = functionMgr.createFunction(name, address, new AddressSet(address),
					SourceType.IMPORTED);
			}
			else if (name != null) {
				SymbolTable symbolTable = program.getSymbolTable();
				symbolTable.createLabel(address, name, SourceType.IMPORTED);
			}
		}
		catch (Exception e) {
			log("Error while creating function at " + address + ": " + e.getMessage());
		}
		return function;
	}

	private void createEntryFunction(String name, int addr) {

		Address entryAddress = getDefaultAddressSpace().getTruncatedAddress(addr, true);
		MemoryBlock block = memory.getBlock(entryAddress);
		if (block == null || !block.isExecute()) {
			return;
		}

		Function function = program.getFunctionManager().getFunctionAt(entryAddress);
		if (function != null) {
			program.getSymbolTable().addExternalEntryPoint(entryAddress);
			return; // symbol-based function already created
		}

		try {
			createOneByteFunction(name, entryAddress, true);
		}
		catch (Exception e) {
			log("Could not create symbol at entry point: " + e.getMessage());
		}
	}

	private AddressSpace getDefaultAddressSpace() {
		return program.getAddressFactory().getDefaultAddressSpace();
	}

	protected void load(TaskMonitor monitor) throws IOException, CancelledException	{
		program.setExecutableFormat(SomLoader.SOM_NAME);
		monitor.setMessage("Completing SOM header parsing...");
		monitor.setCancelEnabled(false);
		som.parse();
		monitor.setCancelEnabled(true);

		int id = program.startTransaction("Load SOM file");
		boolean success = false;
		try {
			ByteProvider byteProvider = som.getByteProvider();
			createFileBytes(byteProvider, monitor);
			addSpaceBlocks();
			addSymbols();
			createEntryFunction("entry", som.getEntry());
			success = true;
		}
		finally {
			program.endTransaction(id, success);
		}
	}

	static void loadSom(SomHeader som, Program program, List<Option> options, MessageLog log,
			TaskMonitor monitor) throws IOException, CancelledException {
		SomProgramBuilder somProgramBuilder = new SomProgramBuilder(som, program, options, log);
		somProgramBuilder.load(monitor);
	}
}
