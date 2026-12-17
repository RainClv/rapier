// Package execsandbox 给 worker 的 shell 出口提供一个可切换的执行后端。
//
// 默认 local：与改造前完全一样，直接在宿主 shell 里跑命令。
// 设 RAPIER_EXEC_BACKEND=docker 后，所有 shell 出口（Bash、后台作业、nuclei、
// 自定义 command 工具的底层）统一被包装成一次性容器：
//
//	docker run --rm --security-opt no-new-privileges --network <net>
//	       -v <workdir>:/work -w /work [-e KEY=VALUE ...]
//	       <image> /bin/sh -c <command>
//
// 这是「进程与文件系统隔离」，不是权限认证：容器里的工具与镜像里的凭据仍然
// 可用，网络策略仍由 --network 与既有出口守卫负责。它的价值在于让 agent 的
// 一次失误不会落到宿主机上，也是跑 XBOW/Cybench 这类带靶场的回归基准的前提。
package execsandbox

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

const (
	// EnvBackend 取值 local（默认）或 docker；其它值按 local 处理。
	EnvBackend = "RAPIER_EXEC_BACKEND"
	// EnvImage 是 docker 后端使用的镜像，默认 rapier-exec:latest。
	EnvImage = "RAPIER_DOCKER_IMAGE"
	// EnvNetwork 传给 docker --network。默认 bridge；离线回归可设 none。
	EnvNetwork = "RAPIER_DOCKER_NETWORK"
)

const (
	defaultImage   = "rapier-exec:latest"
	defaultNetwork = "bridge"
)

// Backend 返回当前执行后端，未知值按 local 处理。
func Backend() string {
	if strings.EqualFold(strings.TrimSpace(os.Getenv(EnvBackend)), "docker") {
		return "docker"
	}
	return "local"
}

// Enabled 报告是否启用了容器后端。
func Enabled() bool { return Backend() == "docker" }

// ShellCommand 返回可直接交给 exec.CommandContext 的程序名与参数。
// workDir 为空时不挂载卷，命令在镜像默认工作目录里跑。
// extraEnv 里的 KEY=VALUE 会被逐条转成 docker -e 参数；无效条目跳过。
func ShellCommand(command, workDir string, extraEnv []string) (string, []string) {
	if !Enabled() {
		name, flags := localShell()
		return name, append(flags, command)
	}
	return Command("/bin/sh", []string{"-c", command}, workDir, extraEnv)
}

// Command 与 ShellCommand 同源，但接收已经拆好的程序与参数（用于自定义 Python
// 工具等非 shell 出口）。容器模式下 workDir 挂到 /work，调用方需把文件路径
// 换成容器内的绝对路径。
func Command(program string, progArgs []string, workDir string, extraEnv []string) (string, []string) {
	if !Enabled() {
		return program, progArgs
	}
	image := strings.TrimSpace(os.Getenv(EnvImage))
	if image == "" {
		image = defaultImage
	}
	network := strings.TrimSpace(os.Getenv(EnvNetwork))
	if network == "" {
		network = defaultNetwork
	}
	args := []string{
		"run", "--rm",
		"--security-opt", "no-new-privileges",
		"--network", network,
	}
	if workDir != "" {
		abs, err := filepath.Abs(workDir)
		if err == nil {
			args = append(args, "-v", abs+":/work", "-w", "/work")
		}
	}
	for _, kv := range extraEnv {
		if k, _, ok := strings.Cut(kv, "="); ok && strings.TrimSpace(k) != "" {
			args = append(args, "-e", kv)
		}
	}
	args = append(args, image, program)
	return "docker", append(args, progArgs...)
}

func localShell() (string, []string) {
	if runtime.GOOS == "windows" {
		return "powershell", []string{"-NoProfile", "-NonInteractive", "-Command"}
	}
	return "bash", []string{"-c"}
}
