package logger

import (
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// Level represents log level
type Level int

const (
	DEBUG Level = iota
	INFO
	WARN
	ERROR
	FATAL
)

var levelNames = map[Level]string{
	DEBUG: "DEBUG",
	INFO:  "INFO",
	WARN:  "WARN",
	ERROR: "ERROR",
	FATAL: "FATAL",
}

var levelColors = map[Level]string{
	DEBUG: "\033[36m", // Cyan
	INFO:  "\033[32m", // Green
	WARN:  "\033[33m", // Yellow
	ERROR: "\033[31m", // Red
	FATAL: "\033[35m", // Magenta
}

const colorReset = "\033[0m"

// Logger is the main logger struct
type Logger struct {
	mu          sync.Mutex
	level       Level
	output      io.Writer
	file        *os.File
	accessFile  *os.File
	useColor    bool
	showCaller  bool
}

var (
	defaultLogger *Logger
	once          sync.Once
)

// Default returns the default logger instance
func Default() *Logger {
	once.Do(func() {
		defaultLogger = New(os.Stdout, INFO)
	})
	return defaultLogger
}

// New creates a new logger
func New(output io.Writer, level Level) *Logger {
	return &Logger{
		level:      level,
		output:     output,
		useColor:   true,
		showCaller: false,
	}
}

// SetLevel sets the log level
func (l *Logger) SetLevel(level Level) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.level = level
}

// SetLevelString sets log level from string
func (l *Logger) SetLevelString(level string) {
	switch strings.ToLower(level) {
	case "debug":
		l.SetLevel(DEBUG)
	case "info":
		l.SetLevel(INFO)
	case "warn", "warning":
		l.SetLevel(WARN)
	case "error":
		l.SetLevel(ERROR)
	case "fatal":
		l.SetLevel(FATAL)
	default:
		l.SetLevel(INFO)
	}
}

// SetOutput sets the output writer
func (l *Logger) SetOutput(output io.Writer) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.output = output
}

// SetFile sets file output
func (l *Logger) SetFile(path string) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	// Create directory if not exists
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return err
	}

	if l.file != nil {
		l.file.Close()
	}

	l.file = f
	l.output = io.MultiWriter(os.Stdout, f)
	return nil
}

// SetAccessLogFile sets access log file
func (l *Logger) SetAccessLogFile(path string) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return err
	}

	if l.accessFile != nil {
		l.accessFile.Close()
	}

	l.accessFile = f
	return nil
}

// SetColor enables or disables color output
func (l *Logger) SetColor(enable bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.useColor = enable
}

// SetShowCaller enables or disables caller info
func (l *Logger) SetShowCaller(show bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.showCaller = show
}

// Close closes log files
func (l *Logger) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.file != nil {
		l.file.Close()
		l.file = nil
	}
	if l.accessFile != nil {
		l.accessFile.Close()
		l.accessFile = nil
	}
}

func (l *Logger) log(level Level, format string, args ...interface{}) {
	if level < l.level {
		return
	}

	l.mu.Lock()
	defer l.mu.Unlock()

	timestamp := time.Now().Format("2006-01-02 15:04:05")
	levelStr := levelNames[level]
	message := fmt.Sprintf(format, args...)

	var caller string
	if l.showCaller {
		_, file, line, ok := runtime.Caller(2)
		if ok {
			file = filepath.Base(file)
			caller = fmt.Sprintf(" [%s:%d]", file, line)
		}
	}

	var output string
	if l.useColor {
		color := levelColors[level]
		output = fmt.Sprintf("%s[%s]%s %s%-5s%s%s %s\n",
			"\033[90m", timestamp, colorReset,
			color, levelStr, colorReset,
			caller, message)
	} else {
		output = fmt.Sprintf("[%s] %-5s%s %s\n", timestamp, levelStr, caller, message)
	}

	fmt.Fprint(l.output, output)

	if level == FATAL {
		os.Exit(1)
	}
}

// Debug logs debug message
func (l *Logger) Debug(format string, args ...interface{}) {
	l.log(DEBUG, format, args...)
}

// Info logs info message
func (l *Logger) Info(format string, args ...interface{}) {
	l.log(INFO, format, args...)
}

// Warn logs warning message
func (l *Logger) Warn(format string, args ...interface{}) {
	l.log(WARN, format, args...)
}

// Error logs error message
func (l *Logger) Error(format string, args ...interface{}) {
	l.log(ERROR, format, args...)
}

// Fatal logs fatal message and exits
func (l *Logger) Fatal(format string, args ...interface{}) {
	l.log(FATAL, format, args...)
}

// Access logs access entry
func (l *Logger) Access(format string, args ...interface{}) {
	l.mu.Lock()
	defer l.mu.Unlock()

	timestamp := time.Now().Format("2006-01-02 15:04:05")
	message := fmt.Sprintf(format, args...)
	entry := fmt.Sprintf("[%s] ACCESS %s\n", timestamp, message)

	if l.accessFile != nil {
		fmt.Fprint(l.accessFile, entry)
	}

	// Also log to main output if debug level
	if l.level <= DEBUG {
		fmt.Fprint(l.output, entry)
	}
}

// Package-level functions using default logger

func Debug(format string, args ...interface{}) {
	Default().Debug(format, args...)
}

func Info(format string, args ...interface{}) {
	Default().Info(format, args...)
}

func Warn(format string, args ...interface{}) {
	Default().Warn(format, args...)
}

func Error(format string, args ...interface{}) {
	Default().Error(format, args...)
}

func Fatal(format string, args ...interface{}) {
	Default().Fatal(format, args...)
}

func Access(format string, args ...interface{}) {
	Default().Access(format, args...)
}

func SetLevel(level Level) {
	Default().SetLevel(level)
}

func SetLevelString(level string) {
	Default().SetLevelString(level)
}

func SetFile(path string) error {
	return Default().SetFile(path)
}

// Adapter for standard library log
type StdLogAdapter struct {
	logger *Logger
	level  Level
}

func (l *Logger) StdLogger(level Level) *log.Logger {
	return log.New(&StdLogAdapter{logger: l, level: level}, "", 0)
}

func (a *StdLogAdapter) Write(p []byte) (n int, err error) {
	a.logger.log(a.level, "%s", strings.TrimSpace(string(p)))
	return len(p), nil
}
