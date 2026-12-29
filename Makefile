# peos-node: one static program, $(BUILD)/peos-node. `make` installs nothing.
CC      ?= cc
CFLAGS  ?= -O2 -g
ALL      = -std=gnu11 -D_GNU_SOURCE -static-pie -fPIE -fstack-protector-strong -ffile-prefix-map=$(CURDIR)=. -D_FORTIFY_SOURCE=2 -Wall -Wextra \
           -Ithird_party/monocypher -Ithird_party/mlkem -Ithird_party/mldsa -Ithird_party/slhdsa
PQ       = -DMLK_CONFIG_PARAMETER_SET=1024 -DMLK_CONFIG_NAMESPACE_PREFIX=peos_node_mlkem \
           -DMLD_CONFIG_PARAMETER_SET=87 -DMLD_CONFIG_NAMESPACE_PREFIX=peos_node_mldsa
SLH      = sha2_256 sha2_512 sha3_api sha3_f1600 slh_dsa slh_sha2 slh_shake
SRC      = main util store limits job children sandbox keeper connection daemon crypto
BUILD   ?= build
OBJ      = $(SRC:%=$(BUILD)/%.o) $(BUILD)/mlkem_native.o $(BUILD)/mldsa_native.o $(BUILD)/monocypher.o \
           $(SLH:%=$(BUILD)/slh/%.o)

$(BUILD)/peos-node: $(OBJ)
	$(CC) $(CFLAGS) $(ALL) -o $@ $(OBJ)

$(BUILD)/%.o: %.c node.h crypto.h job.h Makefile
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) $(ALL) $(PQ) -c -o $@ $<
$(BUILD)/mlkem_native.o: third_party/mlkem/mlkem_native.c
	$(CC) $(CFLAGS) $(ALL) $(PQ) -c -o $@ $<
$(BUILD)/mldsa_native.o: third_party/mldsa/mldsa_native.c
	$(CC) $(CFLAGS) $(ALL) $(PQ) -c -o $@ $<
$(BUILD)/monocypher.o: third_party/monocypher/monocypher.c
	$(CC) $(CFLAGS) $(ALL) -c -o $@ $<
$(BUILD)/slh/%.o: third_party/slhdsa/%.c
	@mkdir -p $(@D)
	$(CC) $(CFLAGS) $(ALL) -c -o $@ $<

clean:
	rm -r $(BUILD)
.PHONY: clean

# the tests: a laptop of their own and a job that tries what it may not
test: $(BUILD)/peos-node $(BUILD)/client $(BUILD)/job.elf $(BUILD)/child.elf
	sh tests/run.sh $(BUILD)
$(BUILD)/client: tests/client.c $(BUILD)/peos-node
	$(CC) $(CFLAGS) $(ALL) $(PQ) -o $@ tests/client.c $(filter-out $(BUILD)/main.o,$(OBJ))
$(BUILD)/job.elf: tests/job.c job.h
	$(CC) -O2 -D_GNU_SOURCE -ffreestanding -fno-stack-protector -fno-pic -nostdlib -static -no-pie -Wl,-Ttext-segment=0x400000 \
	    -Wl,--build-id=none -Wl,-z,noexecstack -o $@ tests/job.c
$(BUILD)/child.elf: tests/child.c
	$(CC) -O1 -ffreestanding -fno-stack-protector -fcf-protection=none -fno-pic -nostdlib -static -no-pie \
	    -Wl,-Ttext-segment=0x10000000 -Wl,--build-id=none -Wl,-z,noexecstack -o $@ tests/child.c
.PHONY: test
