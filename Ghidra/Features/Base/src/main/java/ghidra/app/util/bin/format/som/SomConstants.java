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

/**
 * A collection of constants used in the ELF header.
 */
public interface SomConstants {
	// system_id values
	public static final short SOM_SYSTEM_ID_PARISC10 = 0x20b;
	public static final short SOM_SYSTEM_ID_PARISC11 = 0x210;
	public static final short SOM_SYSTEM_ID_PARISC20 = 0x214;

	// a_magic values
	public static final short SOM_A_MAGIC_EXECUTABLE_LIBRARY = 0x104;
	public static final short SOM_A_MAGIC_RELOCATABLE = 0x106;
	public static final short SOM_A_MAGIC_NON_SHAREABLE_EXECUTABLE = 0x107;
	public static final short SOM_A_MAGIC_NON_SHAREABLE_SHARABLE_EXECUTABLE = 0x108;
	public static final short SOM_A_MAGIC_SHARABLE_DEMAND_LOADABLE_EXECUTABLE = 0x10b;
	public static final short SOM_A_MAGIC_DYNAMIC_LOAD_LIBRARY = 0x10d;
	public static final short SOM_A_MAGIC_SHARED_LIBRARY = 0x10e;
	public static final short SOM_A_MAGIC_RELOCATABLE_SOM_LIBRARY = 0x619;
}
