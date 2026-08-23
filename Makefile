# BRIDGE top-level entry: unified commands for the three pillars (runtime / delivery / performance).
#
#   make build    build the runtime demo + delivery payload + device firmware
#   make test     Python-side tests + device-side C host KAT/interop tests
#   make demo     end-to-end delivery demo (publish -> deliver -> accept -> execute)
#   make negative demo + 5 negative cases (all expected to REJECT)
#   make perf     self-written benchmarks (N=3 wall-clock ratio)
.PHONY: build test demo negative perf clean

build:
	bash runtime/scripts/build.sh
	bash delivery/payload/build.sh
	bash delivery/device/build.sh

test:
	python3 delivery/test/test_gen_ledger_key.py
	python3 delivery/test/test_bridge_crypto.py
	python3 delivery/test/test_roles.py
	python3 delivery/test/test_publisher.py
	python3 delivery/test/test_broker.py
	python3 delivery/codec/lzss/test_lzss.py
	clang -O2 -o /tmp/bridge_tc delivery/device/test/test_crypto.c \
	  delivery/device/crypto/sha256.c delivery/device/crypto/hmac_sha256.c \
	  delivery/device/crypto/hkdf.c && /tmp/bridge_tc
	clang -O2 -o /tmp/bridge_tf delivery/device/test/test_fe.c \
	  delivery/device/identity/puf.c delivery/device/identity/fe.c \
	  delivery/device/crypto/sha256.c delivery/device/crypto/hmac_sha256.c \
	  delivery/device/crypto/hkdf.c && /tmp/bridge_tf
	python3 delivery/device/test/gen_mc_vectors.py
	clang -O2 -o /tmp/bridge_tm delivery/device/test/test_mc.c \
	  delivery/device/crypto/aead_ietf.c delivery/device/crypto/ed_rfc8032.c \
	  delivery/device/crypto/sha512.c delivery/device/crypto/monocypher.c && /tmp/bridge_tm
	@echo "ALL TESTS PASS"

demo:
	bash delivery/scripts/demo.sh

negative:
	bash delivery/scripts/demo.sh negative

perf:
	N=3 bash performance/measure/run_perf.sh

clean:
	rm -rf build delivery/var
