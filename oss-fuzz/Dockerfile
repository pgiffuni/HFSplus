FROM gcr.io/oss-fuzz-base/base-builder-rust
RUN git clone --depth 1 https://github.com/pgiffuni/HFSplus $SRC/hfsplus
WORKDIR $SRC/hfsplus
RUN cp $SRC/hfsplus/oss-fuzz/build.sh $SRC/
