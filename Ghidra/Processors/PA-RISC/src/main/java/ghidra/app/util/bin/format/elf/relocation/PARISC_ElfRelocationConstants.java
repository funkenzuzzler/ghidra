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

public class PARISC_ElfRelocationConstants {
	public static final int R_PARISC_NONE = 0;	/* No reloc. */
	public static final int R_PARISC_DIR21L = 2;
	public static final int R_PARISC_DIR17R = 3;
	public static final int R_PARISC_DIR14R = 6;
	public static final int R_PARISC_DIR64 = 80;
	public static final int R_PARISC_DIR14DR = 84;
}

