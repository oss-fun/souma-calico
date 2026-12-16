//go:build freebsd

package ipfwtable

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
	"testing"
	"time"

	log "github.com/sirupsen/logrus"
	logtest "github.com/sirupsen/logrus/hooks/test"
)

// errExit71 は ipfw が失敗したときの終了状態（EX_OSERR）を模倣する。
var errExit71 = errors.New("exit status 71")

// fakeIpfw は、ipfw のテーブルと、更新スクリプトを標準入力から実行する sh を模倣する。
// 出力の形式は FreeBSD の実機に合わせる（個別のテーブルの list は見出し行を出さない）。
type fakeIpfw struct {
	// テーブル名 -> キー（ipfw が出力する形 "10.0.0.1/32"、追加した順）
	tables map[string][]string
	// ipfw table NAME list の出力を差し替える
	listOverride map[string]string
	// スクリプトの中の ipfw コマンドを、通算で failNth 番目（1 から数える）だけ失敗させる
	failNth      int
	numScriptCmd int
	// 実行されたスクリプト
	runs []*scriptRun
}

type scriptRun struct {
	script  string
	applied []string // 成功したコマンド
}

func newFakeIpfw() *fakeIpfw {
	return &fakeIpfw{
		tables:       map[string][]string{},
		listOverride: map[string]string{},
	}
}

func (f *fakeIpfw) newCmd(name string, arg ...string) CmdIface {
	return &fakeCmd{ipfw: f, name: name, args: arg}
}

// addrKey は addr 型のテーブルのキーを ipfw の出力の形（接頭辞長付き）にする。
func addrKey(k string) string {
	if strings.Contains(k, "/") {
		return k
	}
	if strings.Contains(k, ":") {
		return k + "/128"
	}
	return k + "/32"
}

func (f *fakeIpfw) indexOf(table, key string) int {
	for i, k := range f.tables[table] {
		if k == key {
			return i
		}
	}
	return -1
}

func (f *fakeIpfw) exec(args []string, stdout, stderr io.Writer) error {
	if len(args) < 4 || args[0] != "ipfw" || args[1] != "table" {
		fmt.Fprintf(stderr, "fake ipfw: unsupported command %q\n", args)
		return errExit71
	}
	name, op := args[2], args[3]
	_, exists := f.tables[name]
	switch op {
	case "list":
		if name == "all" {
			var names []string
			for n := range f.tables {
				names = append(names, n)
			}
			sort.Strings(names)
			for _, n := range names {
				fmt.Fprintf(stdout, "--- table(%s), set(0) ---\n", n)
				for _, k := range f.tables[n] {
					fmt.Fprintf(stdout, "%s 0\n", k)
				}
			}
			return nil
		}
		if out, ok := f.listOverride[name]; ok {
			io.WriteString(stdout, out)
			return nil
		}
		if !exists {
			fmt.Fprintf(stderr, "ipfw: Table %s not found\n", name)
			return errExit71
		}
		for _, k := range f.tables[name] {
			fmt.Fprintf(stdout, "%s 0\n", k)
		}
		return nil
	case "create":
		if exists {
			fmt.Fprintln(stderr, "ipfw: Table creation failed: File exists")
			return errExit71
		}
		f.tables[name] = []string{}
		return nil
	case "destroy":
		if !exists {
			fmt.Fprintf(stderr, "ipfw: Table %s not found\n", name)
			return errExit71
		}
		delete(f.tables, name)
		return nil
	case "add", "delete":
		if len(args) != 5 {
			fmt.Fprintf(stderr, "fake ipfw: bad %s command %q\n", op, args)
			return errExit71
		}
		if !exists {
			fmt.Fprintln(stderr, "ipfw: Table not found")
			return errExit71
		}
		key := addrKey(args[4])
		idx := f.indexOf(name, key)
		if op == "add" {
			if idx >= 0 {
				fmt.Fprintf(stdout, "exists: %s 0\n", key)
				fmt.Fprintln(stderr, "ipfw: Adding record failed: record already exists")
				return errExit71
			}
			f.tables[name] = append(f.tables[name], key)
			fmt.Fprintf(stdout, "added: %s 0\n", key)
			return nil
		}
		if idx < 0 {
			fmt.Fprintf(stdout, "not found: %s 0\n", key)
			fmt.Fprintln(stderr, "ipfw: Deleting record failed: record not found")
			return errExit71
		}
		f.tables[name] = append(f.tables[name][:idx], f.tables[name][idx+1:]...)
		fmt.Fprintf(stdout, "deleted: %s 0\n", key)
		return nil
	}
	fmt.Fprintf(stderr, "fake ipfw: unsupported op %q\n", op)
	return errExit71
}

// runScript は sh -s を模倣する。set -e があれば失敗した行で止まり、なければ最後のコマンドの
// 終了状態を返す。
func (f *fakeIpfw) runScript(script string, stdout, stderr io.Writer) error {
	run := &scriptRun{script: script}
	f.runs = append(f.runs, run)
	setE := false
	var lastErr error
	for _, line := range strings.Split(script, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if line == "set -e" {
			setE = true
			continue
		}
		f.numScriptCmd++
		if f.numScriptCmd == f.failNth {
			fmt.Fprintln(stderr, "ipfw: injected failure")
			lastErr = errExit71
		} else {
			lastErr = f.exec(strings.Fields(line), stdout, stderr)
		}
		if lastErr != nil {
			if setE {
				return lastErr
			}
			continue
		}
		run.applied = append(run.applied, line)
	}
	return lastErr
}

type fakeCmd struct {
	ipfw   *fakeIpfw
	name   string
	args   []string
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
	outBuf bytes.Buffer
	err    error
}

func (c *fakeCmd) StdinPipe() (WriteCloserFlusher, error) {
	return nil, errors.New("fakeCmd: StdinPipe not supported")
}

func (c *fakeCmd) StdoutPipe() (io.ReadCloser, error) {
	c.stdout = &c.outBuf
	return io.NopCloser(&c.outBuf), nil
}

func (c *fakeCmd) SetStdin(r io.Reader)  { c.stdin = r }
func (c *fakeCmd) SetStdout(w io.Writer) { c.stdout = w }
func (c *fakeCmd) SetStderr(w io.Writer) { c.stderr = w }

func (c *fakeCmd) Start() error {
	stdout, stderr := c.stdout, c.stderr
	if stdout == nil {
		stdout = io.Discard
	}
	if stderr == nil {
		stderr = io.Discard
	}
	switch {
	case c.name == "ipfw":
		c.err = c.ipfw.exec(append([]string{"ipfw"}, c.args...), stdout, stderr)
	case c.name == "/bin/sh" && len(c.args) == 1 && c.args[0] == "-s":
		var script []byte
		if c.stdin != nil {
			script, _ = io.ReadAll(c.stdin)
		}
		c.err = c.ipfw.runScript(string(script), stdout, stderr)
	default:
		return fmt.Errorf("fakeCmd: unexpected command %s %q", c.name, c.args)
	}
	return nil
}

func (c *fakeCmd) Wait() error { return c.err }

func (c *fakeCmd) Output() ([]byte, error) {
	c.stdout = &c.outBuf
	if err := c.Start(); err != nil {
		return nil, err
	}
	return c.outBuf.Bytes(), c.Wait()
}

func (c *fakeCmd) CombinedOutput() ([]byte, error) {
	c.stdout = &c.outBuf
	c.stderr = &c.outBuf
	if err := c.Start(); err != nil {
		return nil, err
	}
	return c.outBuf.Bytes(), c.Wait()
}

type noopRecorder struct{}

func (noopRecorder) RecordOperation(string) {}

const (
	allPoolsTable = "cali40all-ipam-pools"
	thisHostTable = "cali40this-host"
)

func newTestIpfwTable(f *fakeIpfw) *IpfwTable {
	cfg := NewIPVersionConfig(IPFamilyV4, IpfwTableNamePrefix, nil, nil)
	return NewIpfwTableWithShims(cfg, noopRecorder{}, f.newCmd, func(time.Duration) {})
}

func netTable(id string) IpfwTableMetadata {
	return IpfwTableMetadata{SetID: id, Type: IpfwTableTypeNet}
}

func ipTable(id string) IpfwTableMetadata {
	return IpfwTableMetadata{SetID: id, Type: IpfwTableTypeIP}
}

func dataplaneMembers(s *IpfwTable, name string) []string {
	out := []string{}
	s.mainSetNameToMembers[name].Dataplane().Iter(func(m IpfwTableMember) {
		out = append(out, m.String())
	})
	sort.Strings(out)
	return out
}

// scriptCommands はスクリプトの ipfw コマンドの行を、並べ替えて返す。
func scriptCommands(script string) []string {
	out := []string{}
	for _, line := range strings.Split(script, "\n") {
		if strings.HasPrefix(line, "ipfw ") {
			out = append(out, line)
		}
	}
	sort.Strings(out)
	return out
}

// assertStrings は順序を問わずに比べる。
func assertStrings(t *testing.T, what string, got, want []string) {
	t.Helper()
	got = append([]string{}, got...)
	want = append([]string{}, want...)
	sort.Strings(got)
	sort.Strings(want)
	if strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("%s:\n got:  %q\n want: %q", what, got, want)
	}
}

func assertPanics(t *testing.T, f func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Fatal("expected a panic")
		}
	}()
	f()
}

// T-01: 個別のテーブルの list は見出し行を出さない。すべての行をメンバーとして読む。
func TestResyncReadsMembersWithoutHeader(t *testing.T) {
	f := newFakeIpfw()
	f.tables[allPoolsTable] = []string{"10.244.0.0/16", "10.244.145.4/32", "10.245.0.0/16"}
	s := newTestIpfwTable(f)
	s.AddOrReplaceIpfwTable(netTable("all-ipam-pools"), []string{"10.244.0.0/16", "10.245.0.0/16"})

	if err := s.tryResync(); err != nil {
		t.Fatalf("tryResync: %v", err)
	}
	assertStrings(t, "dataplane members", dataplaneMembers(s, allPoolsTable),
		[]string{"10.244.0.0/16", "10.244.145.4/32", "10.245.0.0/16"})
	if n := s.mainSetNameToMembers[allPoolsTable].PendingUpdates().Len(); n != 0 {
		t.Fatalf("expected no members missing from the dataplane, got %d", n)
	}
}

// T-02: 見出し行があっても（テーブル名が一致すれば）メンバーを読む。
func TestResyncReadsMembersWithMatchingHeader(t *testing.T) {
	f := newFakeIpfw()
	f.tables[allPoolsTable] = nil
	f.listOverride[allPoolsTable] = "--- table(cali40all-ipam-pools), set(0) ---\n10.244.0.0/16 0\n10.245.0.0/16 0\n"
	s := newTestIpfwTable(f)
	s.AddOrReplaceIpfwTable(netTable("all-ipam-pools"), []string{"10.244.0.0/16"})

	if err := s.tryResync(); err != nil {
		t.Fatalf("tryResync: %v", err)
	}
	assertStrings(t, "dataplane members", dataplaneMembers(s, allPoolsTable),
		[]string{"10.244.0.0/16", "10.245.0.0/16"})
}

// T-03: 別のテーブルの見出し行はエラーにする。
func TestResyncRejectsHeaderOfOtherTable(t *testing.T) {
	f := newFakeIpfw()
	f.tables[allPoolsTable] = nil
	f.listOverride[allPoolsTable] = "--- table(cali40masq-ipam-pools), set(0) ---\n10.244.0.0/16 0\n"
	s := newTestIpfwTable(f)
	s.AddOrReplaceIpfwTable(netTable("all-ipam-pools"), []string{"10.244.0.0/16"})

	err := s.tryResync()
	if err == nil || !strings.Contains(err.Error(), "unexpected table") {
		t.Fatalf("expected an unexpected-table error, got %v", err)
	}
}

// T-04: 空のテーブルはメンバー数 0。要求メンバーはすべて追加対象になる。
func TestResyncEmptyTable(t *testing.T) {
	f := newFakeIpfw()
	f.tables[allPoolsTable] = []string{}
	s := newTestIpfwTable(f)
	s.AddOrReplaceIpfwTable(netTable("all-ipam-pools"), []string{"10.244.0.0/16", "10.245.0.0/16"})

	if err := s.tryResync(); err != nil {
		t.Fatalf("tryResync: %v", err)
	}
	assertStrings(t, "dataplane members", dataplaneMembers(s, allPoolsTable), nil)
	if n := s.mainSetNameToMembers[allPoolsTable].PendingUpdates().Len(); n != 2 {
		t.Fatalf("expected 2 members missing from the dataplane, got %d", n)
	}
}

// T-05: 空行や空白だけの行は読み飛ばす。
func TestResyncSkipsBlankLines(t *testing.T) {
	f := newFakeIpfw()
	f.tables[allPoolsTable] = nil
	f.listOverride[allPoolsTable] = "\n10.244.0.0/16 0\n\n   \n  10.245.0.0/16 0  \n\n"
	s := newTestIpfwTable(f)
	s.AddOrReplaceIpfwTable(netTable("all-ipam-pools"), []string{"10.244.0.0/16"})

	if err := s.tryResync(); err != nil {
		t.Fatalf("tryResync: %v", err)
	}
	assertStrings(t, "dataplane members", dataplaneMembers(s, allPoolsTable),
		[]string{"10.244.0.0/16", "10.245.0.0/16"})
}

// T-06: 想定しない形式の行はエラーにする。空のテーブルとして扱って追加を繰り返さない。
func TestResyncRejectsMalformedLines(t *testing.T) {
	for _, tc := range []struct {
		name  string
		meta  IpfwTableMetadata
		table string
		line  string
	}{
		{"key only", netTable("all-ipam-pools"), allPoolsTable, "10.244.0.0/16"},
		{"extra field", netTable("all-ipam-pools"), allPoolsTable, "10.244.0.0/16 0 extra"},
		{"not a CIDR", netTable("all-ipam-pools"), allPoolsTable, "garbage 0"},
		{"bad prefix length", netTable("all-ipam-pools"), allPoolsTable, "10.244.0.0/99 0"},
		{"not an IP", ipTable("this-host"), thisHostTable, "localhost 0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFakeIpfw()
			f.tables[tc.table] = nil
			f.listOverride[tc.table] = "10.245.0.0/16 0\n" + tc.line + "\n"
			s := newTestIpfwTable(f)
			s.AddOrReplaceIpfwTable(tc.meta, []string{"10.245.0.0/16"})

			err := s.tryResync()
			if err == nil || !strings.Contains(err.Error(), "unexpected line") {
				t.Fatalf("expected an unexpected-line error, got %v", err)
			}

			// ApplyUpdates は再同期に失敗し続けるので、更新を実行しないまま
			// 既存の再試行の上限で panic する（エラー処理は変えていない）。
			assertPanics(t, s.ApplyUpdates)
			if len(f.runs) != 0 {
				t.Fatalf("expected no update script to run, got %q", f.runs[0].script)
			}
		})
	}
}

// T-07: ホストアドレスと /32 表記は、テーブルの型に応じて同じメンバーとして扱う。
func TestResyncCanonicalisesHostAddresses(t *testing.T) {
	f := newFakeIpfw()
	f.tables[thisHostTable] = []string{"127.0.0.1/32", "192.168.100.15/32"}
	f.tables[allPoolsTable] = []string{"192.168.100.15/32"}
	s := newTestIpfwTable(f)
	// ip 型: 要求はホストアドレス、実機は /32 表記
	s.AddOrReplaceIpfwTable(ipTable("this-host"), []string{"127.0.0.1", "192.168.100.15"})
	// net 型: 要求はホストアドレス、実機は /32 表記
	s.AddOrReplaceIpfwTable(netTable("all-ipam-pools"), []string{"192.168.100.15"})

	if err := s.tryResync(); err != nil {
		t.Fatalf("tryResync: %v", err)
	}
	for _, name := range []string{thisHostTable, allPoolsTable} {
		if !s.mainSetNameToMembers[name].InSync() {
			t.Fatalf("%s: expected members to be in sync", name)
		}
	}
}

// T-07（続き）: ip 型のテーブルにあるホスト以外の接頭辞長のエントリは、ホストアドレスに
// 丸めずに削除する。
func TestResyncRemovesNonHostEntryFromIPTable(t *testing.T) {
	f := newFakeIpfw()
	f.tables[thisHostTable] = []string{"127.0.0.1/32", "10.0.0.0/24"}
	s := newTestIpfwTable(f)
	s.AddOrReplaceIpfwTable(ipTable("this-host"), []string{"127.0.0.1", "10.0.0.0"})

	s.ApplyUpdates()

	assertStrings(t, "commands", scriptCommands(f.runs[0].script), []string{
		"ipfw table cali40this-host add 10.0.0.0",
		"ipfw table cali40this-host delete 10.0.0.0/24",
	})
	assertStrings(t, "ipfw table", f.tables[thisHostTable], []string{"127.0.0.1/32", "10.0.0.0/32"})
}

// T-08 / T-16: 既存のエントリと要求が一致していれば、追加も削除もしない。
// 修正前は既存のエントリを読めず、すべて追加し直して record already exists で失敗し、
// 再試行の上限で panic していた。
func TestApplyUpdatesWithExistingTablesDoesNothing(t *testing.T) {
	f := newFakeIpfw()
	f.tables[thisHostTable] = []string{"127.0.0.1/32", "192.168.100.15/32"}
	f.tables[allPoolsTable] = []string{"10.244.0.0/16", "10.245.0.0/16"}
	s := newTestIpfwTable(f)
	s.AddOrReplaceIpfwTable(ipTable("this-host"), []string{"127.0.0.1", "192.168.100.15"})
	s.AddOrReplaceIpfwTable(netTable("all-ipam-pools"), []string{"10.244.0.0/16", "10.245.0.0/16"})

	s.ApplyUpdates()

	if len(f.runs) != 0 {
		t.Fatalf("expected no update script, got %q", f.runs[0].script)
	}
}

// T-09: 不足しているエントリだけを追加する。
func TestApplyUpdatesAddsOnlyMissing(t *testing.T) {
	f := newFakeIpfw()
	f.tables[allPoolsTable] = []string{"10.244.0.0/16"}
	s := newTestIpfwTable(f)
	s.AddOrReplaceIpfwTable(netTable("all-ipam-pools"), []string{"10.244.0.0/16", "10.245.0.0/16"})

	s.ApplyUpdates()

	if len(f.runs) != 1 {
		t.Fatalf("expected 1 update script, got %d", len(f.runs))
	}
	assertStrings(t, "commands", scriptCommands(f.runs[0].script), []string{
		"ipfw table cali40all-ipam-pools add 10.245.0.0/16",
	})
}

// T-10 / T-22（仕様書 6.5 の例）: 不要なエントリだけを削除する。
func TestApplyUpdatesDeletesOnlyExtra(t *testing.T) {
	f := newFakeIpfw()
	f.tables[allPoolsTable] = []string{"10.244.0.0/16", "10.244.145.4/32", "10.245.0.0/16"}
	s := newTestIpfwTable(f)
	s.AddOrReplaceIpfwTable(netTable("all-ipam-pools"), []string{"10.244.0.0/16", "10.245.0.0/16"})

	s.ApplyUpdates()

	if len(f.runs) != 1 {
		t.Fatalf("expected 1 update script, got %d", len(f.runs))
	}
	assertStrings(t, "commands", scriptCommands(f.runs[0].script), []string{
		"ipfw table cali40all-ipam-pools delete 10.244.145.4/32",
	})
	assertStrings(t, "ipfw table", f.tables[allPoolsTable], []string{"10.244.0.0/16", "10.245.0.0/16"})
}

// T-15: テーブルがなければ作成してから追加する。
func TestApplyUpdatesCreatesMissingTable(t *testing.T) {
	f := newFakeIpfw()
	s := newTestIpfwTable(f)
	s.AddOrReplaceIpfwTable(netTable("all-ipam-pools"), []string{"10.244.0.0/16"})

	s.ApplyUpdates()

	assertStrings(t, "commands", scriptCommands(f.runs[0].script), []string{
		"ipfw table cali40all-ipam-pools add 10.244.0.0/16",
		"ipfw table cali40all-ipam-pools create type addr",
	})
	assertStrings(t, "ipfw table", f.tables[allPoolsTable], []string{"10.244.0.0/16"})
}

// 管理していない Calico のテーブル（以前の構成の残り）は削除する。
func TestApplyDeletionsRemovesLeftoverTable(t *testing.T) {
	f := newFakeIpfw()
	f.tables[allPoolsTable] = []string{"10.244.0.0/16"}
	f.tables["cali40old-pool"] = []string{"10.99.0.0/16"}
	s := newTestIpfwTable(f)
	s.AddOrReplaceIpfwTable(netTable("all-ipam-pools"), []string{"10.244.0.0/16"})

	s.ApplyUpdates()
	s.ApplyDeletions()

	if _, ok := f.tables["cali40old-pool"]; ok {
		t.Fatal("expected the leftover table to be destroyed")
	}
	if _, ok := f.tables[allPoolsTable]; !ok {
		t.Fatal("expected the managed table to be kept")
	}
}

// スクリプトは set -e で始まる。
func TestUpdateScriptStartsWithSetE(t *testing.T) {
	f := newFakeIpfw()
	s := newTestIpfwTable(f)
	s.AddOrReplaceIpfwTable(netTable("all-ipam-pools"), []string{"10.244.0.0/16"})

	s.ApplyUpdates()

	if !strings.HasPrefix(f.runs[0].script, "set -e\n") {
		t.Fatalf("expected the script to start with set -e, got %q", f.runs[0].script)
	}
}

// T-11: 連続して更新しても、前回のコマンドはスクリプトにもログ用のバッファにも残らない。
func TestConsecutiveUpdatesDoNotCarryOverCommands(t *testing.T) {
	f := newFakeIpfw()
	f.tables[allPoolsTable] = []string{}
	s := newTestIpfwTable(f)
	s.AddOrReplaceIpfwTable(netTable("all-ipam-pools"), []string{"10.244.0.0/16"})
	s.ApplyUpdates()

	s.AddMembers("all-ipam-pools", []string{"10.245.0.0/16"})
	s.ApplyUpdates()

	if len(f.runs) != 2 {
		t.Fatalf("expected 2 update scripts, got %d", len(f.runs))
	}
	assertStrings(t, "second script", scriptCommands(f.runs[1].script), []string{
		"ipfw table cali40all-ipam-pools add 10.245.0.0/16",
	})
	if s.restoreInCopy.String() != f.runs[1].script {
		t.Fatalf("expected the log buffer to hold only the last script, got %q", s.restoreInCopy.String())
	}
}

// T-12: ipfw が失敗したら、ipfw の出力（エラーメッセージ）をログに残す。
// T-14: 失敗の後は実機の状態を読み直し、必要な差分がなければ何もしない。
func TestFailedUpdateLogsOutputAndRecovers(t *testing.T) {
	hook := logtest.NewGlobal()
	defer hook.Reset()

	f := newFakeIpfw()
	f.tables[allPoolsTable] = []string{"10.244.0.0/16"}
	s := newTestIpfwTable(f)
	s.AddOrReplaceIpfwTable(netTable("all-ipam-pools"), []string{"10.244.0.0/16"})
	s.ApplyUpdates()

	// Felix の知らないところで同じエントリが追加された（Felix はまだないと思っている）。
	f.tables[allPoolsTable] = append(f.tables[allPoolsTable], "10.245.0.0/16")
	s.AddMembers("all-ipam-pools", []string{"10.245.0.0/16"})
	s.ApplyUpdates()

	var failure *log.Entry
	for _, e := range hook.AllEntries() {
		if e.Message == "Failed to complete ipfw restore, IP sets may be out-of-sync." {
			failure = e
		}
	}
	if failure == nil {
		t.Fatal("expected a warning about the failed update")
	}
	if out, _ := failure.Data["output"].(string); !strings.Contains(out, "ipfw: Adding record failed: record already exists") {
		t.Fatalf("expected ipfw's error message in the log, got output=%q", out)
	}
	if failure.Data["cmdErr"] == nil {
		t.Fatal("expected cmdErr in the log")
	}
	// 1 回目の更新は失敗し、再同期の後は追加の必要がないのでスクリプトを実行しない。
	if len(f.runs) != 1 {
		t.Fatalf("expected only the failed update script, got %d scripts", len(f.runs))
	}
	assertStrings(t, "ipfw table", f.tables[allPoolsTable], []string{"10.244.0.0/16", "10.245.0.0/16"})
}

// T-13: 複数のコマンドの途中で失敗したら、更新全体を失敗として扱う。
// T-14: 再同期の後は、反映済みのコマンドを繰り返さず、未反映の差分だけを実行する。
func TestPartialFailureRetriesOnlyUnappliedChanges(t *testing.T) {
	f := newFakeIpfw()
	f.tables[allPoolsTable] = []string{"10.99.0.0/16"}
	f.failNth = 2 // 1 つ目のスクリプトの 2 つ目のコマンドで失敗させる
	s := newTestIpfwTable(f)
	s.AddOrReplaceIpfwTable(netTable("all-ipam-pools"),
		[]string{"10.244.0.0/16", "10.245.0.0/16", "10.246.0.0/16"})

	if err := s.tryResync(); err != nil {
		t.Fatalf("tryResync: %v", err)
	}
	s.resyncRequired = false
	if err := s.tryUpdates(); err == nil {
		t.Fatal("expected tryUpdates to report the failure in the middle of the script")
	}
	first := f.runs[0]
	if len(first.applied) != 1 {
		t.Fatalf("expected set -e to stop after the failed command, applied=%q", first.applied)
	}

	// ApplyUpdates と同じく、失敗の後は再同期してからやり直す。
	s.resyncRequired = true
	s.ApplyUpdates()

	if len(f.runs) != 2 {
		t.Fatalf("expected 2 update scripts, got %d", len(f.runs))
	}
	second := f.runs[1]
	for _, done := range first.applied {
		if strings.Contains(second.script, done+"\n") {
			t.Fatalf("command %q was applied already but was run again", done)
		}
	}
	if got := len(first.applied) + len(second.applied); got != 4 {
		t.Fatalf("expected 4 commands applied in total (3 adds and 1 delete), got %d", got)
	}
	assertStrings(t, "ipfw table", f.tables[allPoolsTable],
		[]string{"10.244.0.0/16", "10.245.0.0/16", "10.246.0.0/16"})
}

// FIX-06: QueueResync で、次の ApplyUpdates が実機の状態を読み直す。
func TestQueueResyncRereadsDataplane(t *testing.T) {
	f := newFakeIpfw()
	f.tables[allPoolsTable] = []string{"10.244.0.0/16"}
	s := newTestIpfwTable(f)
	s.AddOrReplaceIpfwTable(netTable("all-ipam-pools"), []string{"10.244.0.0/16"})
	s.ApplyUpdates()

	// Felix の知らないところでエントリが消された。
	f.tables[allPoolsTable] = []string{}
	s.ApplyUpdates()
	if len(f.runs) != 0 {
		t.Fatal("expected no update without a resync")
	}

	s.QueueResync()
	s.ApplyUpdates()
	if len(f.runs) != 1 {
		t.Fatalf("expected 1 update script after QueueResync, got %d", len(f.runs))
	}
	assertStrings(t, "ipfw table", f.tables[allPoolsTable], []string{"10.244.0.0/16"})
}

// 実際の /bin/sh で、set -e のスクリプトが失敗した行で止まり、その出力が返ることを確かめる。
func TestRunRestoreScriptStopsAtFirstFailure(t *testing.T) {
	s := NewIpfwTableWithShims(
		NewIPVersionConfig(IPFamilyV4, IpfwTableNamePrefix, nil, nil),
		noopRecorder{}, newRealCmd, func(time.Duration) {})

	out, err := s.runRestoreScript([]byte(restoreScriptHeader +
		"echo first\necho 'failure message' >&2\nfalse\necho second\n"))
	if err == nil {
		t.Fatal("expected an error from the failed command")
	}
	if !strings.Contains(out, "first") || !strings.Contains(out, "failure message") {
		t.Fatalf("expected stdout and stderr in the output, got %q", out)
	}
	if strings.Contains(out, "second") {
		t.Fatalf("expected the script to stop at the failed command, got %q", out)
	}

	out, err = s.runRestoreScript([]byte(restoreScriptHeader + "echo ok\n"))
	if err != nil || out != "ok\n" {
		t.Fatalf("expected success, got out=%q err=%v", out, err)
	}
}

// 出力は末尾の max バイトだけを残す。
func TestTailBufferKeepsOnlyTheEnd(t *testing.T) {
	b := &tailBuffer{max: 8}
	io.WriteString(b, "0123")
	if b.String() != "0123" {
		t.Fatalf("got %q", b.String())
	}
	io.WriteString(b, "456789")
	io.WriteString(b, "AB")
	if got, want := b.String(), "(first 4 bytes omitted)\n456789AB"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	io.WriteString(b, strings.Repeat("x", 20))
	if got, want := b.String(), "(first 24 bytes omitted)\nxxxxxxxx"; got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}
