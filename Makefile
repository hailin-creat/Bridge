# BRIDGE 顶层入口：三大支柱（runtime / delivery / performance）的统一命令。
#
#   make build    构建运行时演示 + 交付负载 + 设备固件
#   make test     Python 侧测试 + 设备侧 C 宿主 KAT/互操作测试
#   make demo     端到端交付演示（发布→交付→设备验收→执行）
#   make negative 演示 + 5 个负面用例（全部预期 REJECT）
#   make perf     自写基准（N=3 墙钟比）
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
