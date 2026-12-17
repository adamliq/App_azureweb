// .npy files (format 1.0/2.0, 1-D, C order), byte-equal with numpy.save and
// webprint.vectors.write_npy: header "{'descr': ..., 'fortran_order': False, 'shape': (n,), }"
// padded with spaces to a multiple of 64 bytes (magic + length included) and ended by "\n".

const DTYPES = {
  "<i8": BigInt64Array, "<u8": BigUint64Array, "<i4": Int32Array, "<u4": Uint32Array,
  "<i2": Int16Array, "<u2": Uint16Array, "|i1": Int8Array, "|u1": Uint8Array, "|b1": Uint8Array,
  "<f4": Float32Array, "<f8": Float64Array,
};
const MAGIC = [0x93, 0x4e, 0x55, 0x4d, 0x50, 0x59];   // \x93NUMPY

export class NpyError extends Error {
  constructor(message) { super(message); this.name = "NpyError"; }
}

/** The descr numpy writes for a typed array (BigInt arrays as 8-byte ints). */
export function descrOf(arr) {
  for (const [d, C] of Object.entries(DTYPES)) if (arr instanceof C && d !== "|b1") return d;
  throw new NpyError(`no .npy dtype for ${arr?.constructor?.name}`);
}

/** Encode a 1-D typed array as .npy bytes. `descr` converts (e.g. Int32Array → "<i8"). */
export function encodeNpy(values, descr = descrOf(values)) {
  const C = DTYPES[descr];
  if (!C) throw new NpyError(`unsupported dtype ${descr}`);
  let data = values;
  if (!(values instanceof C) || descr === "|b1") {
    data = new C(values.length);
    const big = C === BigInt64Array || C === BigUint64Array;
    for (let i = 0; i < values.length; i++) {
      const v = values[i];
      data[i] = big ? BigInt(v) : descr === "|b1" ? (v ? 1 : 0) : Number(v);
    }
  }
  let header = `{'descr': '${descr}', 'fortran_order': False, 'shape': (${data.length},), }`;
  const pad = 64 - ((10 + header.length + 1) % 64);
  header = header + " ".repeat(pad) + "\n";
  const nb = data.length * C.BYTES_PER_ELEMENT;
  const out = new Uint8Array(10 + header.length + nb);
  out.set(MAGIC, 0);
  out[6] = 1; out[7] = 0;
  out[8] = header.length & 0xff; out[9] = header.length >> 8;
  for (let i = 0; i < header.length; i++) out[10 + i] = header.charCodeAt(i);
  out.set(new Uint8Array(data.buffer, data.byteOffset, nb), 10 + header.length);
  return out;
}

/** Decode .npy bytes into {descr, shape, data} (data is an aligned typed array copy-free when
 * possible). Rejects anything but 1-D C-order arrays of the supported dtypes. */
export function decodeNpy(bytes, { maxElements = 1 << 30 } = {}) {
  const u8 = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  if (u8.length < 10 || MAGIC.some((b, i) => u8[i] !== b)) throw new NpyError("not a .npy file");
  const major = u8[6];
  let hlen, start;
  if (major === 1) { hlen = u8[8] | (u8[9] << 8); start = 10; }
  else if (major === 2 || major === 3) {
    hlen = (u8[8] | (u8[9] << 8) | (u8[10] << 16)) + u8[11] * 16777216; start = 12;
  } else throw new NpyError(`unsupported .npy version ${major}`);
  if (start + hlen > u8.length) throw new NpyError("truncated .npy header");
  let header = "";
  for (let i = start; i < start + hlen; i++) header += String.fromCharCode(u8[i]);
  const descr = /'descr':\s*'([^']+)'/.exec(header)?.[1];
  const fortran = /'fortran_order':\s*(True|False)/.exec(header)?.[1];
  const shapeM = /'shape':\s*\(([^)]*)\)/.exec(header);
  if (!descr || !fortran || !shapeM) throw new NpyError(`bad .npy header ${JSON.stringify(header)}`);
  if (fortran !== "False") throw new NpyError("fortran-order .npy files are not supported");
  const shape = shapeM[1].split(",").map((s) => s.trim()).filter(Boolean).map(Number);
  if (shape.length !== 1 || !Number.isSafeInteger(shape[0]) || shape[0] < 0) {
    throw new NpyError(`only 1-D .npy arrays are supported, not shape (${shapeM[1]})`);
  }
  const C = DTYPES[descr];
  if (!C) throw new NpyError(`unsupported dtype ${descr}`);
  const n = shape[0];
  if (n > maxElements) throw new NpyError(`.npy array too large (${n})`);
  const off = start + hlen;
  const nb = n * C.BYTES_PER_ELEMENT;
  if (off + nb > u8.length) throw new NpyError(`truncated .npy data (${u8.length - off} of ${nb} bytes)`);
  const abs = u8.byteOffset + off;
  const data = abs % C.BYTES_PER_ELEMENT === 0
    ? new C(u8.buffer, abs, n)
    : new C(u8.slice(off, off + nb).buffer);
  return { descr, shape, data };
}

/** Int64 → Int32Array (throws when a value does not fit): in-memory index arrays. */
export function toInt32(arr) {
  if (arr instanceof Int32Array) return arr;
  const out = new Int32Array(arr.length);
  for (let i = 0; i < arr.length; i++) {
    const v = Number(arr[i]);
    if (v > 2147483647 || v < -2147483648) throw new NpyError(`index ${v} does not fit 32 bits`);
    out[i] = v;
  }
  return out;
}
