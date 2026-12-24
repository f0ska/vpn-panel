package tunnel

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"sync"
)

// socketVariable names the environment variable that marks a process started by
// ssh as askpass and tells it where the application listens.
const socketVariable = "VPN_PANEL_ASKPASS_SOCKET"

type askpassRequest struct {
	Text   string `json:"text"`
	Notice bool   `json:"notice"`
}

type askpassReply struct {
	Answer string `json:"answer"`
}

// AskpassRequested reports whether ssh started this process to show a prompt.
// Such a process must only call RunAskpass.
func AskpassRequested() bool { return os.Getenv(socketVariable) != "" }

// RunAskpass is the entry point of the askpass process. It passes the prompt to
// the application and prints the answer for ssh. The result is the exit code.
func RunAskpass() int {
	if len(os.Args) != 2 {
		return 1
	}
	conn, err := net.Dial("unix", os.Getenv(socketVariable))
	if err != nil {
		return 1
	}
	defer conn.Close()
	err = json.NewEncoder(conn).Encode(askpassRequest{
		Text:   os.Args[1],
		Notice: os.Getenv("SSH_ASKPASS_PROMPT") == "none",
	})
	if err != nil {
		return 1
	}
	var reply askpassReply
	if json.NewDecoder(conn).Decode(&reply) != nil {
		return 1
	}
	if _, err := fmt.Println(reply.Answer); err != nil {
		return 1
	}
	return 0
}

// Prompt is a question ssh asks. Stopping the process cancels it.
type Prompt struct {
	Text string
	// Notice means that ssh only informs the user, for example to touch a
	// security key, and takes no answer.
	Notice bool

	once   sync.Once
	answer chan string
}

// Answer passes the answer to ssh. Only the first call has an effect.
func (p *Prompt) Answer(answer string) {
	p.once.Do(func() { p.answer <- answer })
}

// serveAskpass handles one askpass process until it is answered or either side
// closes conn.
func serveAskpass(conn net.Conn, emit func(Event)) {
	defer conn.Close()
	decoder := json.NewDecoder(conn)
	var req askpassRequest
	if decoder.Decode(&req) != nil {
		return
	}
	prompt := &Prompt{Text: req.Text, Notice: req.Notice, answer: make(chan string, 1)}
	emit(PromptOpened{prompt})
	defer emit(PromptClosed{prompt})

	gone := make(chan struct{})
	go func() {
		defer close(gone)
		conn.Read(make([]byte, 1))
	}()
	select {
	case answer := <-prompt.answer:
		json.NewEncoder(conn).Encode(askpassReply{answer})
	case <-gone:
	}
}
