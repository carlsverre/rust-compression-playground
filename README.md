# rust-compression

Results:

```
Frames  Skips  Compressed  Uncompressed  Ratio  Check  Filename
    64      0    5.82 KiB                       XXH64  data.zst
    64      0    6.00 KiB      6.25 MiB  1066.667  XXH64  data.zstd
    64      0    6.00 KiB      6.25 MiB  1066.667  XXH64  data.zstd.raw
    64      0    5.82 KiB                       XXH64  data.zstd.stream
-----------------------------------------------------------------
   256      0    23.6 KiB                       XXH64  4 files


Frames           Type Block  Compressed  Uncompressed    Ratio   Filename
    64       LZ4Frame   B5D      33.62K         6.25M     0.53%  data.lz4
```

Notes:

- the difference in compression between zstd files is just due to zeekstd not including content lengths in each frame header.
- If I'm always writing a whole frame at a time, `run_zstd` is the way to go
- If I am writing frames page by page, then `run_zstd_raw` is the way to go
- LZ4 is ~5x worse for this trivial data... but it sounds like that's probably true for many data distributions. But LZ4 is very fast. And very portable.
