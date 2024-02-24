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

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.*;

import ghidra.app.util.Option;
import ghidra.app.util.bin.BinaryReader;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.bin.format.som.SomException;
import ghidra.app.util.bin.format.som.SomHeader;
import ghidra.app.util.opinion.SomProgramBuilder;
import ghidra.app.util.bin.format.som.SomSpaceDictionaryRecord;
import ghidra.app.util.bin.format.som.SomSubSpaceDictionaryRecord;
import ghidra.app.util.importer.MessageLog;
import ghidra.framework.model.*;
import ghidra.framework.options.Options;
import ghidra.program.model.lang.Endian;
import ghidra.program.model.listing.Program;
import ghidra.program.util.ExternalSymbolResolver;
import ghidra.util.Msg;
import ghidra.util.NumericUtilities;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

/**
 * A {@link Loader} for processing executable and linking files (ELF).
 */
public class SomLoader extends AbstractLibrarySupportLoader {

	public final static String SOM_NAME = "System Object Model (SOM)";
	public final static String SOM_ENTRY_FUNCTION_NAME = "entry";
	public final static String SOM_FILE_TYPE_PROPERTY = "SOM File Type";
	public final static String SOM_SOURCE_FILE_PROPERTY_PREFIX = "SOM Source File ["; // followed by "#]"

	public SomLoader() {
	}

	@Override
	public List<Option> getDefaultOptions(ByteProvider provider, LoadSpec loadSpec,
			DomainObject domainObject, boolean loadIntoProgram) {

		// NOTE: add-to-program is not supported

		List<Option> options =
			super.getDefaultOptions(provider, loadSpec, domainObject, loadIntoProgram);

		return options;
	}

	@Override
	public String validateOptions(ByteProvider provider, LoadSpec loadSpec, List<Option> options,
			Program program) {
		return super.validateOptions(provider, loadSpec, options, program);
	}

	@Override
	public Collection<LoadSpec> findSupportedLoadSpecs(ByteProvider provider) throws IOException {
		List<LoadSpec> loadSpecs = new ArrayList<>();
		try {
			SomHeader som = new SomHeader(provider, null);

			List<QueryResult> results =
				QueryOpinionService.query(getName(), som.getMachineName(), som.getFlags());
			for (QueryResult result : results) {
				boolean add = true;
				// Some languages are defined with sizes smaller than 32
					loadSpecs.add(new LoadSpec(this, 0, result));
				}
			if (loadSpecs.isEmpty()) {
				loadSpecs.add(new LoadSpec(this, 0, true));
			}
		}
		catch (SomException e) {
			Msg.error(this, e);
			// not a problem, it's not an elf
		}

		return loadSpecs;
	}

	@Override
	public void load(ByteProvider provider, LoadSpec loadSpec, List<Option> options,
			Program program, TaskMonitor monitor, MessageLog log)
			throws IOException, CancelledException {
		try {
			SomHeader som = new SomHeader(provider, msg -> log.appendMsg(msg));
			SomProgramBuilder.loadSom(som, program, options, log, monitor);
		}
		catch (SomException e) {
			Msg.error(this,  e);
			throw new IOException(e.getMessage());
		}
	}

	@Override
	protected void postLoadProgramFixups(List<Loaded<Program>> loadedPrograms, Project project,
			List<Option> options, MessageLog messageLog, TaskMonitor monitor)
			throws CancelledException, IOException {
		super.postLoadProgramFixups(loadedPrograms, project, options, messageLog, monitor);
	}

	@Override
	public String getName() {
		return SOM_NAME;
	}
}
