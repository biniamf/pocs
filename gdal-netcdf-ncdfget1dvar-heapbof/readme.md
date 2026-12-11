## Heap buffer overflow in netCDF driver `NCDFGet1DVar` via unbounded `nc_get_vara_text`

`NCDFGet1DVar` (`frmts/netcdf/netcdfdataset.cpp`) allocates a fixed 8192-byte heap buffer via `CPLCalloc(NCDF_MAX_STR_LEN)` and then calls `nc_get_vara_text` to read `nVarLen` bytes into it, where `nVarLen` is the dimension length from the file header — fully attacker-controlled and unbounded. A crafted netCDF file with an NC_CHAR coordinate variable whose dimension length exceeds 8192 causes a heap buffer overflow of `(nVarLen - 8192)` bytes of attacker-controlled content.

The function is reached on a plain `gdalinfo` open — no write access or special configuration required.

- **Version:** GDAL master `cedf7f1cda`
- **Vulnerability type:** Heap buffer overflow (CWE-122)
- **File:** `frmts/netcdf/netcdfdataset.cpp`
- **Function:** `NCDFGet1DVar`

### Vulnerable Code

```cpp
// netcdfdataset.cpp:11071-11091
/* Allocate guaranteed minimum size */
size_t nVarValueSize = NCDF_MAX_STR_LEN;                              // 8192  (:11071)
char *pszVarValue =
    static_cast<char *>(CPLCalloc(nVarValueSize, sizeof(char)));       // 8192-byte heap alloc (:11073)

// ...

size_t nVarLen = 0;
status = nc_inq_dimlen(nCdfId, nVarDimId, &nVarLen);                  // from file header, unbounded

// ...

size_t start[1] = {0};
size_t count[1] = {nVarLen};

// ...

case NC_CHAR:
    nc_get_vara_text(nCdfId, nVarId, start, count, pszVarValue);       // writes nVarLen bytes (:11090)
    pszVarValue[nVarLen] = '\0';                                       // NUL at index nVarLen (:11091)
    break;
```

`nVarLen` comes from `nc_inq_dimlen`, which reads the dimension length directly from the netCDF file header. There is no check that `nVarLen <= NCDF_MAX_STR_LEN` before calling `nc_get_vara_text`. The comment "Allocate guaranteed minimum size" at line 11070 indicates the buffer was intended as a floor, not a cap — but the NC_CHAR path never reallocates (unlike the numeric paths, which use `NCDFSafeStrcat` with dynamic resizing).

### Root Cause

The buffer is allocated to `NCDF_MAX_STR_LEN` (8192) bytes. The `nc_get_vara_text` call writes `nVarLen` bytes from the file. No check enforces `nVarLen <= NCDF_MAX_STR_LEN`, and the NC_CHAR code path does not reallocate.

### PoC

The crafted file `poc_ncdfget1dvar.nc` is a classic netCDF file with a 3D data variable `data(extra_dim, y, x)` and a 1D NC_CHAR coordinate variable `extra_dim` with dimension length 16384 (2x the buffer size), filled with `'A'` bytes.

```bash
ASAN_OPTIONS=detect_leaks=0 gdalinfo poc_ncdfget1dvar.nc
```

### Sanitizer Output 

```
==35883==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x625000004900
WRITE of size 8192 at 0x625000004900 thread T0
    #0 memcpy (libclang_rt.asan_osx_dynamic.dylib)
    #1 ncx_getn_schar_schar (libnetcdf.22.dylib:x86_64+0x325da)   <- stock libnetcdf, no source line
    #2 getNCvx_schar_schar  (libnetcdf.22.dylib:x86_64+0x6a32)
    #3 NC3_get_vara         (libnetcdf.22.dylib:x86_64+0x5196)
    #4 nc_get_vara_text     (libnetcdf.22.dylib:x86_64+0x4b6b2)
    #5 NCDFGet1DVar(int, int, char**) netcdfdataset.cpp:11090      <- GDAL call site
    #6 netCDFDataset::Open(GDALOpenInfo*) netcdfdataset.cpp:9010
    #7 GDALDriver::Open(GDALOpenInfo*, bool) gdaldriver.cpp:105
    #8 GDALDataset::Open(...) gdaldataset.cpp:4379
    #9 GDALOpenEx gdaldataset.cpp:4120
    #10 main gdalinfo_bin.cpp:104

0x625000004900 is located 0 bytes after 8192-byte region [0x625000002900,0x625000004900)
allocated by thread T0 here:
    #0 malloc (libclang_rt.asan_osx_dynamic.dylib)
    #1 CPLCalloc cpl_conv.cpp:178
    #2 NCDFGet1DVar(int, int, char**) netcdfdataset.cpp:11073      <- GDAL's 8192-byte buffer
    #3 netCDFDataset::Open(GDALOpenInfo*) netcdfdataset.cpp:9010

SUMMARY: AddressSanitizer: heap-buffer-overflow in memcpy
```

### Credit

Found by multi-agent vulnerability research pipeline, then hand-triaged and confirmed with the reproducer above.


