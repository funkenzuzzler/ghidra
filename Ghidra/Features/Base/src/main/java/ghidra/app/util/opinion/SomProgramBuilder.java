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
				Msg.info(this, "Unexpected SOM memory block load conflict when creating '" + name + "' at " +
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
			Msg.info(this, space.toString());
			for (SomSubSpaceDictionaryRecord subspace : space.getSubSpaces()) {
				if (subspace.subSpaceLength() == 0) {
					continue;
				}
				int start = subspace.subSpaceStart();
				int len = subspace.subSpaceStart();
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
					Msg.info(this, e.getMessage());
					throw new IOException(e.getMessage());
				}
			}
		}
	}

	private void addSymbols() {
		for (SymbolDictionaryRecord symbol: som.getSymbols()) {
			int value = symbol.getValue();
			Address addr = program.getAddressFactory().getDefaultAddressSpace().getAddress(value);
			String name = symbol.getName();
			SymbolTable symbolTable = program.getSymbolTable();
			try {
				symbolTable.createLabel(addr, name, SourceType.IMPORTED);
			} catch (InvalidInputException e) {
				Msg.error(this,  "failed to add symbol " + name);
			}
		}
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
