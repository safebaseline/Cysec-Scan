.PHONY: all build frontend backend release deploy-test local-run local-mysql local-stop local-status test docker clean run

# 一键远程部署目标（可用变量覆盖）
DEPLOY_HOST ?= 192.168.31.200
DEPLOY_USER ?= whoami

all: build

# 前端构建（产物复制到 cmd/cysec/webdist 嵌入二进制）
frontend:
	cd web && npm install && npm run build
	rm -rf server/cmd/cysec/webdist
	cp -r web/dist server/cmd/cysec/webdist

backend:
	cd server && CGO_ENABLED=0 go build -o ../dist/cysec ./cmd/cysec

build: frontend backend

# 双平台发布构建：Windows (dist/cysec.exe) + Linux amd64 (dist/cysec-linux-amd64)
# nuclei 引擎以 Go 库链接、SQLite 用 modernc 纯 Go 驱动，交叉编译无需 CGO
release: frontend
	cd server && GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -o ../dist/cysec.exe ./cmd/cysec
	cd server && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o ../dist/cysec-linux-amd64 ./cmd/cysec

# 一键远程部署：构建前端并嵌入、编译 Linux 产物、SSH 部署到测试机
# 密码走环境变量 CYSEC_DEPLOY_PW（未设置时 deploy_remote.py 交互输入）
deploy-test: frontend
	cd server && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 go build -o ../dist/cysec-linux-amd64 ./cmd/cysec
	python deploy/deploy_remote.py --host $(DEPLOY_HOST) --user $(DEPLOY_USER)

# 本地一键运行（Git Bash / Linux）：SQLite 零依赖；MySQL 需本机 Docker
# 例：make local-run / make local-run PORT=18080 / make local-run DETACH=--detach
local-run:
	bash deploy/local.sh sqlite $(DETACH)

local-mysql:
	bash deploy/local.sh mysql $(DETACH)

local-stop:
	bash deploy/local.sh stop

local-status:
	bash deploy/local.sh status

test:
	cd server && go test ./...

run: build
	./dist/cysec -config configs/config.yaml

docker:
	docker build -t cysec-scan:latest .

clean:
	rm -rf web/dist server/cmd/cysec/webdist dist
