package main

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/metacubex/mihomo/config"
	C "github.com/metacubex/mihomo/constant"
)

// DownloadCases is one file of profiles whose data files are missing or broken.
type DownloadCases struct {
	Data     Data                    `json:"data"`
	Profiles map[string]DownloadCase `json:"profiles"`
}

// DownloadCase is a profile, in which $WEB is a server and $LOGIN the same with a name and a password, with the files in the folder of the core and the pages of the
// server. Each file is the name of one made from the data, `first:` a number of its bytes, or
// what stands behind `text:`. `cut:` before a page lets the
// server hang up halfway, and `404:` sends it with that status. Without a page the server hangs up at once.
type DownloadCase struct {
	Profile string            `json:"profile"`
	Home    map[string]string `json:"home"`
	// Web gives the pages by their path. If there are several, each request gets the next.
	Web map[string][]string `json:"web"`
}

// DownloadAnswers is what the reference does.
type DownloadAnswers struct {
	Reference string `json:"reference"`
	// Files are those made from the data, in base64.
	Files    map[string][]byte         `json:"files"`
	Profiles map[string]DownloadAnswer `json:"profiles"`
}

// DownloadAnswer is why the profile is refused, what the server was asked for, and the files that are there in the end.
type DownloadAnswer struct {
	Error string            `json:"error,omitempty"`
	Asked []string          `json:"asked,omitempty"`
	Home  map[string]string `json:"home,omitempty"`
}

// answerDownloads asks a process of its own for each case: the reference keeps in mind which files it has seen.
func answerDownloads(cases *DownloadCases, reference string) (*DownloadAnswers, error) {
	files, err := cases.Data.files()
	if err != nil {
		return nil, err
	}
	answers := &DownloadAnswers{Reference: reference, Files: files, Profiles: map[string]DownloadAnswer{}}
	for _, name := range sortedKeys(cases.Profiles) {
		answer, err := answerDownload(cases.Profiles[name], files)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		answers.Profiles[name] = answer
	}
	return answers, nil
}

func content(files map[string][]byte, name string) []byte {
	if text, found := strings.CutPrefix(name, "text:"); found {
		return []byte(text)
	}
	if rest, found := strings.CutPrefix(name, "first:"); found {
		count, name, _ := strings.Cut(rest, ":")
		end, _ := strconv.Atoi(count)
		return files[name][:end]
	}
	return files[name]
}

func answerDownload(held DownloadCase, files map[string][]byte) (answer DownloadAnswer, err error) {
	home, err := os.MkdirTemp("", "oracle")
	if err != nil {
		return answer, err
	}
	defer os.RemoveAll(home)
	for name, from := range held.Home {
		if err := os.WriteFile(filepath.Join(home, name), content(files, from), 0o600); err != nil {
			return answer, err
		}
	}
	count := map[string]int{}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		asked := request.Method + " " + request.URL.RequestURI() + " as " + request.UserAgent()
		if name, password, found := request.BasicAuth(); found {
			asked += " by " + name + " with " + password
		}
		answer.Asked = append(answer.Asked, asked)
		pages := held.Web[request.URL.RequestURI()]
		at := count[request.URL.RequestURI()]
		count[request.URL.RequestURI()]++
		if len(pages) == 0 {
			panic(http.ErrAbortHandler)
		}
		page, cut := strings.CutPrefix(pages[min(at, len(pages)-1)], "cut:")
		page, lost := strings.CutPrefix(page, "404:")
		body := content(files, page)
		writer.Header().Set("Content-Length", fmt.Sprint(len(body)))
		if lost {
			writer.WriteHeader(http.StatusNotFound)
		}
		if cut {
			_, _ = writer.Write(body[:len(body)/2])
			_ = http.NewResponseController(writer).Flush()
			panic(http.ErrAbortHandler)
		}
		_, _ = writer.Write(body)
	}))
	defer server.Close()
	server.Config.ErrorLog = nil

	program, err := os.Executable()
	if err != nil {
		return answer, err
	}
	command := exec.Command(program, "-load", home)
	host := strings.TrimPrefix(server.URL, "http://")
	// The same with a login. Parted, as nothing in this repository may look like a link that has one.
	login := "http://" + "me:p%40w" + "@" + host
	command.Stdin = strings.NewReader(strings.NewReplacer("$WEB", server.URL, "$LOGIN", login).Replace(held.Profile))
	said, err := command.Output()
	var exit *exec.ExitError
	switch {
	case errors.As(err, &exit):
		answer.Error = "the reference crashes: it exits"
	case err != nil:
		return answer, err
	default:
		answer.Error = strings.NewReplacer(
			"http://"+"me:***"+"@"+host, "$HIDDEN", server.URL, "$WEB", host, "$HOST", home, "$HOME",
			// Which of two spaces protobuf writes depends on the build.
			"proto:\u00a0", "proto: ",
		).Replace(string(said))
	}
	left, err := os.ReadDir(home)
	if err != nil {
		return answer, err
	}
	answer.Home = map[string]string{}
	for _, file := range left {
		text, err := os.ReadFile(filepath.Join(home, file.Name()))
		if err != nil {
			return answer, err
		}
		answer.Home[file.Name()] = describe(files, text)
	}
	return answer, nil
}

// describe names the file that a text is the same as.
func describe(files map[string][]byte, text []byte) string {
	for name, file := range files {
		if bytes.Equal(file, text) {
			return name
		}
	}
	if string(text) == "broken" {
		return "text:broken"
	}
	return fmt.Sprintf("%d bytes", len(text))
}

// loadProfile reads one profile in the process of its own, and prints why it is refused.
func loadProfile(home string) error {
	C.SetHomeDir(home)
	C.SetConfig(filepath.Join(home, "config.yaml"))
	var text bytes.Buffer
	if _, err := text.ReadFrom(os.Stdin); err != nil {
		return err
	}
	if _, err := config.Parse(text.Bytes()); err != nil {
		fmt.Print(err)
	}
	return nil
}
