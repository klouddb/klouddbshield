package config

import (
	"bufio"
	"context"
	"flag"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/jedib0t/go-pretty/v6/text"
	"github.com/mitchellh/mapstructure"
	"github.com/rs/zerolog/log"
	"github.com/spf13/viper"

	"github.com/klouddb/klouddbshield/model"
	"github.com/klouddb/klouddbshield/pkg/backuphistory"
	cons "github.com/klouddb/klouddbshield/pkg/const"
	"github.com/klouddb/klouddbshield/pkg/piiscanner"
	"github.com/klouddb/klouddbshield/pkg/postgresdb"
	"github.com/klouddb/klouddbshield/pkg/utils"
)

type Config struct {
	MySQL    *MySQL               `toml:"mysql"`
	Postgres *postgresdb.Postgres `toml:"postgres"`
	App      App                  `toml:"app"`

	CustomTemplate string `toml:"customTemplate"`

	PostgresCheckSet utils.Set[string]

	LogParser          *LogParser
	LogParserConfigErr error

	GeneratePassword *GeneratePassword `toml:"generatePassword"`

	Collector       Collector  `toml:"collector"`
	CheckMainServer bool       `toml:"-"`
	MainServer      MainServer `toml:"mainserver"`

	Crons []Cron `toml:"crons"`

	RunCrons bool `toml:"-"`

	// LogToFile writes terminal output to /var/log/klouddbshield/ciscollector_output_*.log
	// instead of stdout. Defaults to true for --setup-cron, false otherwise.
	LogToFile bool `toml:"-"`

	Email *AuthConfig `toml:"email"`

	PiiScanner       PiiScannerInput    `toml:"piiscanner"`
	PiiScannerConfig *piiscanner.Config `toml:"-"`

	BackupCompliance BackupComplianceInput `toml:"backup_compliance"`
	Pgaudit          PgauditInput          `toml:"pgaudit"`

	OutputType           string `toml:"outputType"`
	PprofAddr            string `toml:"-"` // --pprof-addr (net/http/pprof for soak / quarterly tests)
	CreatePostgresConfig bool   `toml:"-"`
	ConfigAudit          bool   `toml:"-"`
	SSLCheck             bool   `toml:"-"`
	// CompareConfig is an array of connection strings for multiple PostgreSQL servers
	CompareConfig []string `toml:"compare-config"`

	CompareConfigBaseServer string `toml:"compare-config-base-server"`

	// BackupPath is the path to the backup directory which we will use to
	// understand if we are taking backup on daily basis or not
	BackupHistoryInput backuphistory.BackupHistoryInput `toml:"-"`

	Storage    StorageConfig `toml:"storage"`
	StorageSet bool          `toml:"-"`
}

func NewPiiInteractiveMode(pgConfig *postgresdb.Postgres, printAll, spacyOnly, summary bool) (*piiscanner.Config, error) {
	if pgConfig == nil {
		return nil, fmt.Errorf(cons.Err_PostgresConfig_Missing)
	}

	var readOption string
	if !spacyOnly {
		readOption = strings.TrimSpace(ReadInput("Please enter run option", piiscanner.RunOption_DataScan_String))
		_, ok := piiscanner.RunOptionMap[readOption]
		if !ok {
			return nil, fmt.Errorf("invalid run option %s, valid options are %s", readOption, strings.Join(piiscanner.RunOptionSlice(), ", "))
		}
	}
	readExcludeTable := strings.TrimSpace(ReadInput("Please enter exclude tables ( e.g table1,table2,table3 )", ""))
	readIncludeTable := strings.TrimSpace(ReadInput("Please enter include tables ( e.g table1,table2,table3 )", ""))

	readDatabase := strings.TrimSpace(ReadInput("Please enter database name", pgConfig.DBName))
	readSchema := strings.TrimSpace(ReadInput("Please enter schema name", "public"))
	readRegion := strings.TrimSpace(ReadInput("Please enter pii region (india or empty)", ""))

	fmt.Println()

	return piiscanner.NewConfigWithRegion(pgConfig, readOption, readExcludeTable,
		readIncludeTable, readDatabase, readSchema, readRegion, printAll, spacyOnly, summary)
}

type AuthConfig struct {
	Host     string `toml:"host"`
	Port     int    `toml:"port"`
	Username string `toml:"username"`
	Password string `toml:"password"`
}

type LogParser struct {
	Commands []string

	PgSettings *model.PgSettings

	Begin time.Time
	End   time.Time

	LogFiles []string

	// IpFilePath string

	HbaConfFile string
}

func NewLogParser(logParser string, beginTime, endTime, prefix, logfile, hbaConfigFile string) (*LogParser, error) {
	commands := []string{logParser}
	if logParser == "all" {
		commands = []string{}
		for _, cmd := range cons.LogParserChoiseMapping {
			if cmd == cons.LogParserCMD_All {
				continue
			}
			commands = append(commands, cmd)
		}

		// added sorting to make sure the order is same in output
		sort.StringSlice(commands).Sort()
	}

	prefix = strings.TrimSpace(prefix)
	logfile = strings.TrimSpace(logfile)
	// ipfile = strings.TrimSpace(ipfile)
	beginTime = strings.TrimSpace(beginTime)
	endTime = strings.TrimSpace(endTime)
	hbaConfigFile = strings.TrimSpace(hbaConfigFile)

	// Valid Command map
	validCommands := utils.NewSet[string]()
	for _, command := range cons.LogParserChoiseMapping {
		validCommands.Add(command)
	}

	for _, command := range commands {
		if !validCommands.Contains(command) {
			return nil, fmt.Errorf("invalid command %s, Valid Commands are %s.", command, strings.Join(validCommands.Slice(), " , "))
		}
	}

	if prefix == "" {
		return nil, fmt.Errorf("log line prefix is required")
	}

	var begin, end time.Time
	var err error
	if beginTime != "" {
		begin, err = time.Parse("2006-01-02 15:04:05", beginTime)
		if err != nil {
			return nil, fmt.Errorf("error while parsing begin time: %v", err)
		}
	}

	if endTime != "" {
		end, err = time.Parse("2006-01-02 15:04:05", endTime)
		if err != nil {
			return nil, fmt.Errorf("error while parsing end time: %v", err)
		}
	}

	// List matching log files via Glob, then drop those older than begin.
	files, skippedBeforeBegin, err := listLogFiles(logfile, begin)
	if err != nil {
		return nil, fmt.Errorf("error while validating log file name %s (%v)", logfile, err)
	}

	if len(files) == 0 {
		if !begin.IsZero() && skippedBeforeBegin > 0 {
			return nil, fmt.Errorf("no log files left after filtering by begin time %s (matched %d file(s) older than begin for pattern %s)",
				begin.Format("2006-01-02 15:04:05"), skippedBeforeBegin, logfile)
		}
		return nil, fmt.Errorf("no file found for given pattern %s", logfile)
	}

	// if utils.NewSetFromSlice(commands).IsAvailable(cons.LogParserCMD_MismatchIPs) {
	// 	if ipfile == "" {
	// 		return nil, fmt.Errorf("ip file path is required for mismatch_ips command")
	// 	}
	// 	if _, err := os.Stat(ipfile); err != nil {
	// 		return nil, fmt.Errorf("error while validating ip file name %s (%v)", ipfile, err)
	// 	}
	// }

	return &LogParser{
		Commands: commands,

		PgSettings: &model.PgSettings{
			LogLinePrefix: prefix,
		},

		Begin: begin,
		End:   end,

		LogFiles: files,
		// IpFilePath:  ipfile,
		HbaConfFile: hbaConfigFile,
	}, nil
}

// IsValidTime checks if given time is between begin and end time
func (a *LogParser) IsValidTime(t time.Time) bool {
	// if begin and end time is not zero then check if t is between begin and end time
	if !a.Begin.IsZero() && a.Begin.After(t) {
		return false
	}

	if !a.End.IsZero() && a.End.Before(t) {
		return false
	}

	// if begin time or end time is not set then return true
	return true
}

type MySQL struct {
	Host     string `toml:"host"`
	Port     string `toml:"port"`
	User     string `toml:"user"`
	Password string `toml:"password"`
	// DBName      string `toml:"dbname"`
	// SSLmode     string `toml:"sslmode"`
	PingCheck   bool `toml:"pingCheck"`
	MaxIdleConn int  `toml:"maxIdleConn"`
	MaxOpenConn int  `toml:"maxOpenConn"`
}

func (p *MySQL) HtmlReportName() string {
	return fmt.Sprintf("mysql_%s:%s", p.Host, p.Port)
}

type GeneratePassword struct {
	Length           int `toml:"length"`
	NumberCount      int `toml:"numberCount"`
	NumUppercase     int `toml:"numUppercase"`
	SpecialCharCount int `toml:"specialCharCount"`
}

type App struct {
	Debug              bool   `toml:"debug"`
	Hostname           string `toml:"hostname"`
	Run                bool
	RunPostgres        bool
	RunMySql           bool
	RunRds             bool
	Verbose            bool
	Control            string
	VerboseRDS         bool
	VerboseMySQL       bool
	VerbosePostgres    bool
	HBASacanner        bool
	VerboseHBASacanner bool

	RunMysqlConnTest             bool
	RunPostgresConnTest          bool
	RunGeneratePassword          bool
	RunGenerateEncryptedPassword bool
	RunPwnedUsers                bool
	RunPwnedPasswords            bool
	InputDirectory               string
	UseDefaults                  bool
	ThrottlerLIMIT               int

	PrintSummaryOnly bool

	TransactionWraparound bool

	PrintProcessTime bool
}

var Version = "dev"

func NewConfig() (*Config, error) {
	var verbose bool
	var version bool
	var help bool
	var run bool
	flag.BoolVar(&run, "r", run, "Run")

	var runPostgres bool
	flag.BoolVar(&runPostgres, "run-postgres", runPostgres, "Run Postgres")

	var runMySql bool
	flag.BoolVar(&runMySql, "run-mysql", runMySql, "Run MySQL")

	var runRds bool
	flag.BoolVar(&runRds, "run-rds", runRds, "Run AWS RDS")
	flag.BoolVar(&runRds, "run-aurora", runRds, "Run AWS Aurora")

	var hbaScanner bool
	flag.BoolVar(&hbaScanner, "hba-scanner", hbaScanner, "Run HBA Scanner")

	var runPostgresConnTest, runGeneratePassword, runGenerateEncryptedPassword, runPwnedUsers, runPwnedPassword bool
	flag.BoolVar(&runPostgresConnTest, "run-password-attack-simulator", runPostgresConnTest, "Run Postgres Connection Test")
	flag.BoolVar(&runGeneratePassword, "run-password-generator", runGeneratePassword, "Run Generate Password")
	flag.BoolVar(&runGenerateEncryptedPassword, "run-encrypt-password", runGenerateEncryptedPassword, "Run Generate Encrypted Password")
	flag.BoolVar(&runPwnedUsers, "run-pwned-users", runPwnedUsers, "Run Pwned Users")
	flag.BoolVar(&runPwnedPassword, "run-pwned-password", runPwnedPassword, "Run Pwned Password")

	var control string
	var userDefaults bool
	var printSummaryReport bool
	var inputDirectory string
	var allchecks bool
	var setupCron bool
	var checkMainServer bool
	var printProcessTime bool
	flag.BoolVar(&verbose, "verbose", verbose, "As of today verbose only works for a specific control. Ex ciscollector -r --verbose --control 6.7")
	flag.StringVar(&control, "control", control, "Check verbose detail for individual control.\nMake sure to use this with --verbose option.\nEx: ciscollector -r --verbose --control 6.7")
	flag.BoolVar(&allchecks, "allchecks", allchecks, "Run all checks")
	flag.BoolVar(&setupCron, "setup-cron", setupCron, "Setup cron for ciscollector")
	flag.BoolVar(&checkMainServer, "check-mainserver", checkMainServer, "Test collector connection to main-server (reachability, token, register)")
	flag.BoolVar(&printProcessTime, "process-time", printProcessTime, "Print process time")

	var customTemplatePath string
	flag.StringVar(&customTemplatePath, "custom-template", customTemplatePath, "Custom template path for postgres checks")

	// flags related to log parsing
	var logParser string
	var logfile string
	flag.StringVar(&logParser, "logparser", logParser, `To run logparse using with flags. for more details use ciscollector --help`)
	flag.StringVar(&logfile, "file-path", "", "File path e.g /location/to/log/file.log. required for all commands in log parser. for more details use ciscollector --help")

	var beginTime, endTime string
	// read begin time
	flag.StringVar(&beginTime, "begin-time", "", "Begin time for log filtering. format supported [2006-01-02 15:04:05]. optional flag for log parser. for more details use ciscollector --help")
	// read end time
	flag.StringVar(&endTime, "end-time", "", "End time for log filtering. format supported [2006-01-02 15:04:05]. optional flag for log parser. for more details use ciscollector --help")
	var prefix string
	flag.StringVar(&prefix, "prefix", "", "Log line prefix for offline parsing. required for all commands in log parser")
	// var ipFilePath string
	// flag.StringVar(&ipFilePath, "ip-file-path", "", "File path for ip list. requered for mismatch_ips command in log parser") // TODO removed because we are not using missing_ip command
	var hbaConfigFile string
	flag.StringVar(&hbaConfigFile, "hba-file", "", "file path for pg_hba.conf. for unused_lines command in log parser")
	var outputType string
	flag.StringVar(&outputType, "output-type", "", "Output type for log parser. supported types are json, csv, table")
	var cpuLimit int
	flag.IntVar(&cpuLimit, "cpu-limit", cpuLimit, "CPU limit for log parser. default is 0")

	flag.BoolVar(&userDefaults, "y", run, "Use default options")
	flag.StringVar(&inputDirectory, "dir", "", "Directory")
	// flag.BoolVar(&hbaSacanner, "r", run, "Run")
	// flag.BoolVar(&runMySql, "run-mysql", runMySql, "Run MySQL")
	// flag.BoolVar(&runPostgres, "run-postgres", runPostgres, "Run Postgres")
	// flag.BoolVar(&runRds, "run-rds", runRds, "Run AWS RDS")
	// flag.BoolVar(&verbose, "v", verbose, "Verbose")
	flag.BoolVar(&version, "version", version, "Print version")
	flag.BoolVar(&help, "help", help, "Print help")
	flag.BoolVar(&help, "h", help, "Print help")

	var piiscannerRunOption, excludeTable, includeTable, database, schema, piiRegion string
	var printAllResults, spacyOnly, printSummaryOnly bool
	var piiScanner bool
	flag.BoolVar(&piiScanner, "piiscanner", false, "Run pii scanner (uses [piiscanner] from kshieldconfig.toml)")
	flag.StringVar(&piiscannerRunOption, "piiscanner-run-option", "", "Override [piiscanner].run_option (datascan, metascan, deepscan, spacyscan)")
	flag.StringVar(&excludeTable, "exclude-table", "", "Exclude table for pii scanner")
	flag.StringVar(&includeTable, "include-table", "", "Include table for pii scanner")
	flag.StringVar(&database, "database", "", "Database name for pii scanner")
	flag.StringVar(&schema, "schema", "public", "Schema name for pii scanner")
	flag.StringVar(&piiRegion, "pii-region", "", "PII region pack: empty=legacy entities (updated credit-card only), india=DPDPA package")
	var targetHost, targetPort string
	flag.StringVar(&targetHost, "target-host", "", "Postgres host for PII scan (overrides [postgres])")
	flag.StringVar(&targetPort, "target-port", "", "Postgres port for PII scan (matches cron postgres block)")
	flag.BoolVar(&printAllResults, "print-all", false, "Print all results for pii scanner")
	flag.BoolVar(&spacyOnly, "spacy-only", false, "Run spacy only for pii scanner")
	flag.BoolVar(&printSummaryOnly, "print-summary", false, "Print summary only for pii scanner")

	var config string
	flag.StringVar(&config, "config", "/etc/klouddbshield", "Config file path")

	var pprofAddr string
	flag.StringVar(&pprofAddr, "pprof-addr", "", "Optional pprof listen address (e.g. 127.0.0.1:6060) for CPU/heap profiling during PgAudit soak tests")

	var transactionWraparound bool
	flag.BoolVar(&transactionWraparound, "transaction-wraparound", transactionWraparound, "Generate transaction wraparound report")

	var createPostgresConfig bool
	flag.BoolVar(&createPostgresConfig, "create-postgres-config", false, "Create postgres config")

	var configAudit bool
	flag.BoolVar(&configAudit, "config-audit", configAudit, "Config audit")

	var sslCheck bool
	flag.BoolVar(&sslCheck, "ssl-check", sslCheck, "SSL check")

	var backupCompliance bool
	flag.BoolVar(&backupCompliance, "backup-compliance", false, "Run backup compliance scan (requires pg_backup_compliance extension)")

	var backupHistoryInput backuphistory.BackupHistoryInput
	flag.StringVar(&backupHistoryInput.BackupPath, "backup-path", "", "Backup path")
	flag.StringVar(&backupHistoryInput.BackupTool, "backup-tool", "", "Backup tool")
	flag.StringVar(&backupHistoryInput.BackupFrequency, "backup-frequency", "", "Backup frequency")

	var compareConfig compareConfigFlag
	flag.Var(&compareConfig, "compare-config", "Connection strings for multiple PostgreSQL servers to compare (can be specified multiple times)")

	var compareConfigBaseServer string
	flag.StringVar(&compareConfigBaseServer, "compare-config-base-server", "", "Base server for comparison")

	var persistJSON bool
	flag.BoolVar(&persistJSON, "json", false, "Persist scan report to ~/.klouddb SQLite for dashboard")

	var logToFile bool
	flag.BoolVar(&logToFile, "log-to-file", false, "Write terminal output to /var/log/klouddbshield/ciscollector_output_<time>.log instead of the terminal (default true with --setup-cron; use --log-to-file=false to keep cron output on the terminal)")

	flag.Parse()

	logToFileSet := false
	flag.Visit(func(f *flag.Flag) {
		if f.Name == "log-to-file" {
			logToFileSet = true
		}
	})

	if cpuLimit != 0 {
		runtime.GOMAXPROCS(cpuLimit)
	}

	if setupCron {
		c, err := LoadConfig(config)
		if err != nil {
			return nil, err
		}

		c.RunCrons = true

		c.PprofAddr = strings.TrimSpace(pprofAddr)

		c.LogToFile = true
		if logToFileSet {
			c.LogToFile = logToFile
		}

		return c, nil
	}

	if checkMainServer {
		c, err := LoadConfig(config)
		if err != nil {
			return nil, err
		}
		c.CheckMainServer = true
		c.PprofAddr = strings.TrimSpace(pprofAddr)
		return c, nil
	}

	if version {
		log.Debug().Str("version", Version).Send()
		os.Exit(0)
	}
	if help {
		PrintHelp()
		os.Exit(0)
	}

	if !run && !verbose && !allchecks && logParser == "" && !piiScanner &&
		!spacyOnly && !configAudit && !sslCheck && !transactionWraparound &&
		!runPostgres && !runMySql && !runRds && !hbaScanner &&
		!runPostgresConnTest && !runGeneratePassword && !runGenerateEncryptedPassword &&
		!runPwnedUsers && !runPwnedPassword && backupHistoryInput.BackupTool == "" &&
		!createPostgresConfig && len(compareConfig) == 0 && !backupCompliance {
		fmt.Println("> For Help: " + text.FgGreen.Sprint("ciscollector --help"))
		os.Exit(0)
	}

	c := &Config{}
	if !runRds {
		var err error
		c, err = LoadConfig(config)
		if err != nil && logParser == "" {
			return nil, fmt.Errorf("loading config: %v", err)
		}
	}

	c.App.PrintProcessTime = printProcessTime
	c.OutputType = outputType
	c.LogToFile = logToFile

	var piiConfig *piiscanner.Config
	if piiScanner || (spacyOnly && !run) {
		pgForPII := c.FirstPostgres()
		if strings.TrimSpace(targetHost) != "" || strings.TrimSpace(targetPort) != "" {
			pgForPII = c.ResolvePostgresTarget(targetHost, targetPort, database)
			c.Postgres = pgForPII
		}
		var err error
		piiConfig, err = c.BuildPiiScannerConfig(pgForPII, PiiScannerOverrides{
			RunOption:     piiscannerRunOption,
			Database:      database,
			Schema:        schema,
			ExcludeTables: excludeTable,
			IncludeTables: includeTable,
			Region:        piiRegion,
			PrintAll:      printAllResults,
			SpacyOnly:     spacyOnly,
			PrintSummary:  printSummaryOnly,
		})
		if err != nil {
			fmt.Println("Error in creating pii scanner config: ", text.FgHiRed.Sprint(err))
			os.Exit(1)
		}
	}

	// if controlVerbose != "" {
	// 	fmt.Print(controlVerbose)
	// }
	if allchecks {
		runPostgres = true
		hbaScanner = true
		logParser = cons.LogParserCMD_All
		runPwnedUsers = true
		printSummaryReport = true
		transactionWraparound = true
		sslCheck = true
	} else if run && !verbose {
		if customTemplatePath != "" {
			fmt.Print(cons.MSG_ChoiseCustomTemplate)
		} else {
			fmt.Print(cons.MSG_Choise)
		}
		choice := 0
		fmt.Scanln(&choice) //nolint:errcheck
		switch choice {
		case cons.SelectionIndex_AllCommands: // All Postgres checks(Recommended)
			runPostgres = true
			hbaScanner = true
			logParser = cons.LogParserCMD_All
			runPwnedUsers = true
			printSummaryReport = true
			transactionWraparound = true
			sslCheck = true

		case cons.SelectionIndex_PostgresChecks: // Postgres CIS and User Security checks
			runPostgres = true
			response := "N"
			fmt.Print("Do you also want to run HBA Scanner?(y/N):")
			fmt.Scanln(&response) //nolint:errcheck
			if strings.ToLower(response) == "y" || strings.ToLower(response) == "yes" {
				hbaScanner = true
			}

		case cons.SelectionIndex_HBAScanner: // HBA Scanner
			hbaScanner = true

		case cons.SelectionIndex_PIIScanner: // PII Db Scanner
			var err error
			piiConfig, err = NewPiiInteractiveMode(c.Postgres, printAllResults, spacyOnly, printSummaryOnly)
			if err != nil {
				fmt.Println("Error in creating pii scanner config: ", text.FgHiRed.Sprint(err))
				os.Exit(1)
			}

		case cons.SelectionIndex_InactiveUsers: // Inactive user report
			logParser = cons.LogParserCMD_InactiveUser

		case cons.SelectionIndex_UniqueIPs: // Client ip report
			logParser = cons.LogParserCMD_UniqueIPs
		case cons.SelectionIndex_HBAUnusedLines: // HBA unused lines report
			logParser = cons.LogParserCMD_HBAUnusedLines

		case cons.SelectionIndex_PasswordManager: // Password Manager
			fmt.Println("1. Password attack simulator")
			fmt.Println("2. Password generator")
			fmt.Println("3. Encrypt a password(scram-sha-256)")
			fmt.Println("4. Match common usernames")
			fmt.Println("5. Pawned password detector")
			fmt.Printf("Enter your choice to execute(1/2/3/4/5):")
			choice := 0
			fmt.Scanln(&choice) //nolint:errcheck
			switch choice {
			case 1:
				runPostgresConnTest = true
			case 2:
				runGeneratePassword = true
			case 3:
				runGenerateEncryptedPassword = true
			case 4:
				runPwnedUsers = true
			case 5:
				runPwnedPassword = true
			default:
				fmt.Println("Invalid Choice, Please Try Again.")
				os.Exit(1)
			}

		case cons.SelectionIndex_PasswordLeakScanner: // Password leak scanner
			logParser = cons.LogParserCMD_PasswordLeakScanner

		case cons.SelectionIndex_AWSRDS: // AWS RDS Sec Report
			runRds = true

		case cons.SelectionIndex_AWSAurora: // AWS Aurora Sec Report
			runRds = true

		case cons.SelectionIndex_MySQL: // MySQL Report
			runMySql = true

		case cons.SelectionIndex_TransactionWraparound: // Transaction Wraparound
			transactionWraparound = true

		case cons.SelectionIndex_Exit: // Exit
			os.Exit(0)

		case cons.SelectionIndex_CreatePostgresConfig:
			createPostgresConfig = true

		case cons.SelectionIndex_ConfigAuditing:
			configAudit = true

		case cons.SelectionIndex_CompareConfig:
			compareConfigBaseServer = ReadInput("Enter the base server for comparison", "")
			if compareConfigBaseServer == "" {
				fmt.Println("Base server is required")
				os.Exit(1)
			}

			configs := ReadInput("Enter the connection strings for the servers to compare (can be specified comma separated)", "")
			if configs == "" {
				fmt.Println("No connection strings provided")
				os.Exit(1)
			}

			for _, config := range strings.Split(configs, ",") {
				config = strings.TrimSpace(config)
				if config == "" {
					continue
				}
				compareConfig = append(compareConfig, config)
			}

			if len(compareConfig) == 0 {
				fmt.Println("No connection strings provided")
				os.Exit(1)
			}

			fmt.Println(compareConfig)

		case cons.SelectionIndex_SSLCheck:
			sslCheck = true

		case cons.SelectionIndex_BackupAuditTool:
			backupHistoryInput.BackupTool = ReadInput("Enter the backup tool (e.g pg_dump, pg_basebackup, pgbackrest)", "pg_dump")
			if backupHistoryInput.BackupTool != "pgbackrest" {
				backupHistoryInput.BackupPath = ReadInput("Enter the backup path (e.g /path/to/backup)", "")
			}
			backupHistoryInput.BackupFrequency = ReadInput("Enter the backup frequency (e.g daily, weekly, monthly)", "")

			if backupHistoryInput.BackupTool == "" || backupHistoryInput.BackupFrequency == "" {
				fmt.Println("Backup tool and frequency are required")
				os.Exit(1)
			}

			if backupHistoryInput.BackupTool != "pgbackrest" && backupHistoryInput.BackupTool != "pg_dump" && backupHistoryInput.BackupTool != "pg_dumpall" && backupHistoryInput.BackupTool != "pg_basebackup" {
				fmt.Println("Invalid backup tool. Supported tools are pg_dump, pg_dumpall, pg_basebackup")
				os.Exit(1)
			}
			if backupHistoryInput.BackupTool != "pgbackrest" && backupHistoryInput.BackupPath == "" {
				fmt.Println("Backup path is required for " + backupHistoryInput.BackupTool)
				os.Exit(1)
			}

		default:
			fmt.Println("Invalid Choice, Please Try Again.")
			os.Exit(1)
		}
	}

	c.PiiScannerConfig = piiConfig
	c.PostgresCheckSet = utils.NewDummyContainsAllSet[string]()
	c.BackupHistoryInput = backupHistoryInput
	c.CreatePostgresConfig = createPostgresConfig
	c.ConfigAudit = configAudit
	c.SSLCheck = sslCheck
	if backupCompliance {
		c.BackupCompliance.Enabled = true
	}
	if customTemplatePath != "" {
		c.CustomTemplate = customTemplatePath
	}
	if c.CustomTemplate != "" {
		var checkNumbers []string
		var err error
		if strings.HasSuffix(c.CustomTemplate, ".json") {
			checkNumbers, err = utils.LoadJsonTemplate(c.CustomTemplate)
		} else if strings.HasSuffix(c.CustomTemplate, ".csv") {
			checkNumbers, err = utils.LoadCSVTemplate(c.CustomTemplate)
		} else {
			return nil, fmt.Errorf("Invalid file format. Supported formats are json and csv")
		}

		if err != nil {
			return nil, fmt.Errorf("loading custom template: %v", err)
		}

		c.PostgresCheckSet = utils.NewSetFromSlice(checkNumbers)
	}

	c.App.Run = run
	c.App.RunMySql = runMySql
	c.App.RunPostgres = runPostgres
	c.App.RunRds = runRds
	c.App.Verbose = verbose
	c.App.Control = control
	c.App.HBASacanner = hbaScanner
	c.App.RunPostgresConnTest = runPostgresConnTest
	c.App.RunPwnedUsers = runPwnedUsers
	c.App.RunPwnedPasswords = runPwnedPassword
	c.App.RunGeneratePassword = runGeneratePassword
	c.App.RunGenerateEncryptedPassword = runGenerateEncryptedPassword
	c.App.UseDefaults = userDefaults
	c.App.InputDirectory = inputDirectory
	c.App.PrintSummaryOnly = printSummaryReport
	c.App.TransactionWraparound = transactionWraparound
	c.PiiScannerConfig = piiConfig
	if customTemplatePath != "" {
		c.CustomTemplate = customTemplatePath
	}

	if run && verbose {
		if customTemplatePath != "" {
			fmt.Print(cons.MSG_ChoiseCustomTemplate)
		} else {
			fmt.Print(cons.MSG_Choise)
		}
		choice := 0
		fmt.Scanln(&choice) //nolint:errcheck

		switch choice {
		case cons.SelectionIndex_AllCommands: // All Postgres checks(Recommended)
			if c.App.Verbose && c.Postgres != nil {
				c.App.VerbosePostgres = true
			} else {
				fmt.Println(cons.Err_PostgresConfig_Missing)
				os.Exit(1)
			}

			if c.App.Verbose && c.Postgres != nil {
				c.App.VerboseHBASacanner = true
			} else {
				fmt.Println(cons.Err_PostgresConfig_Missing)
				os.Exit(1)
			}

			c.App.PrintSummaryOnly = true
			logParser = cons.LogParserCMD_All
			c.App.RunPwnedUsers = true
			c.App.TransactionWraparound = true

		case cons.SelectionIndex_PostgresChecks: // Postgres checks
			if c.App.Verbose && c.Postgres != nil {
				c.App.VerbosePostgres = true
			} else {
				fmt.Println(cons.Err_PostgresConfig_Missing)
				os.Exit(1)
			}

		case cons.SelectionIndex_HBAScanner: // HBA Scanner
			if c.App.Verbose && c.Postgres != nil {
				c.App.VerboseHBASacanner = true
			} else {
				fmt.Println(cons.Err_PostgresConfig_Missing)
				os.Exit(1)
			}
		case cons.SelectionIndex_PIIScanner: // PII DB Scanner
			fmt.Println("Verbose feature is not available for PII DB Scanner yet .. Will be added in future releases")
		case cons.SelectionIndex_InactiveUsers: // Inactive user report
			fmt.Println("Verbose feature is not available for Inactive user yet .. Will be added in future releases")
			os.Exit(1)
		case cons.SelectionIndex_UniqueIPs: // Client ip report
			fmt.Println("Verbose feature is not available for Client IP user yet .. Will be added in future releases")
			os.Exit(1)
		case cons.SelectionIndex_HBAUnusedLines: // HBA unused lines report
			fmt.Println("Verbose feature is not available for HBA Unused lines yet .. Will be added in future releases")
			os.Exit(1)
		case cons.SelectionIndex_PasswordManager: // Password Manager
			fmt.Println("1. Password attack simulator")
			fmt.Println("2. Password generator")
			fmt.Println("3. Encrypt a password(scram-sha-256)")
			fmt.Println("4. Match common usernames")
			fmt.Println("5. Pawned password detector")
			fmt.Printf("Enter your choice to execute(1/2/3/4/5):")
			choice := 0
			fmt.Scanln(&choice) //nolint:errcheck
			switch choice {
			case 1:
				c.App.RunPostgresConnTest = true
			case 2:
				c.App.RunGeneratePassword = true
			case 3:
				c.App.RunGenerateEncryptedPassword = true
			case 4:
				c.App.RunPwnedUsers = true
			case 5:
				c.App.RunPwnedPasswords = true
			default:
				fmt.Println("Invalid Choice, Please Try Again.")
				os.Exit(1)
			}
		case cons.SelectionIndex_PasswordLeakScanner: // Password leak scanner
			fmt.Println("Verbose feature is not available for Password Leak lines yet .. Will be added in future releases")
			os.Exit(1)

		case cons.SelectionIndex_AWSRDS: // AWS RDS Sec Report
			fmt.Println("Verbose feature is not available for MySQL and RDS yet .. Will be added in future releases")
			os.Exit(1)

		case cons.SelectionIndex_AWSAurora: // AWS Aurora Sec Report
			fmt.Println("Verbose feature is not available for MySQL and RDS yet .. Will be added in future releases")
			os.Exit(1)
		case cons.SelectionIndex_MySQL: // MySQL Report
			fmt.Println("Verbose feature is not available for MySQL and RDS yet .. Will be added in future releases")
			os.Exit(1)

		case cons.SelectionIndex_TransactionWraparound: // Transaction Wraparound
			fmt.Println("Verbose feature is not available for Transactions yet .. Will be added in future releases")
			os.Exit(1)

		case cons.SelectionIndex_Exit:
			os.Exit(0)

		case cons.SelectionIndex_CreatePostgresConfig:
			createPostgresConfig = true

		case cons.SelectionIndex_ConfigAuditing:
			c.ConfigAudit = true

		case cons.SelectionIndex_CompareConfig:
			fmt.Println("Verbose feature is not available for Compare Config yet .. Will be added in future releases")
			os.Exit(1)

		case cons.SelectionIndex_SSLCheck:
			fmt.Println("Verbose feature is not available for SSL Check yet .. Will be added in future releases")
			os.Exit(1)

		default:
			fmt.Println("Invalid Choice, Please Try Again.")
			os.Exit(1)
		}
	}

	var err error
	if c.App.Hostname == "" {
		c.App.Hostname, err = os.Hostname()
		if err != nil {
			return nil, fmt.Errorf("getting hostname: %v", err)
		}
	}
	if c.MySQL == nil && c.Postgres == nil && !runRds && c.LogParser == nil && c.BackupHistoryInput.BackupTool == "" && !c.HasCronPostgres() {
		return nil, fmt.Errorf(cons.Err_PostgresConfig_Missing)
	}
	if c.MySQL != nil && c.Postgres != nil && !runRds {
		return nil, fmt.Errorf(cons.Err_MysqlConfig_Missing)
	}
	if c.MySQL == nil && runMySql {
		return nil, fmt.Errorf(cons.Err_OldversionSuggestion_Postgres)
	}

	// Backup compliance may use only [[crons.commands.postgres]]; top-level [postgres] is optional then.
	backupNeedsTopLevelPostgres := c.BackupCompliance.Enabled && len(c.BackupComplianceTargets()) == 0
	postgresConfigNeeded := runPostgres || c.App.HBASacanner || c.PiiScannerConfig != nil || c.App.TransactionWraparound || c.SSLCheck || backupNeedsTopLevelPostgres
	if c.Postgres == nil && postgresConfigNeeded {
		return nil, fmt.Errorf(cons.Err_OldversionSuggestion_Mysql)
	}
	if c.MySQL != nil && c.MySQL.User == "" && runMySql {
		fmt.Printf("Enter Your MySQL DB User: ")
		fmt.Scanln(&c.MySQL.User) //nolint:errcheck
	}
	if c.MySQL != nil && c.MySQL.Password == "" && runMySql {
		fmt.Printf("Enter Your DB MySQL Password for %s: ", c.MySQL.User)
		fmt.Scanln(&c.MySQL.Password) //nolint:errcheck
	}

	if c.Postgres != nil && c.Postgres.User == "" && postgresConfigNeeded {
		fmt.Printf("Enter Your Postgres DB User: ")
		fmt.Scanln(&c.Postgres.User) //nolint:errcheck
	}
	if c.Postgres != nil && c.Postgres.Password == "" && postgresConfigNeeded {
		fmt.Printf("Enter Your DB Postgres Password for %s: ", c.Postgres.User)
		fmt.Scanln(&c.Postgres.Password) //nolint:errcheck
	}

	if c.GeneratePassword == nil {
		c.GeneratePassword = &GeneratePassword{
			Length:           20,
			NumberCount:      2,
			NumUppercase:     2,
			SpecialCharCount: 2,
		}
	}

	if logParser != "" {
		if run || (allchecks && prefix == "") {
			c.LogParser, c.LogParserConfigErr = getLogParserInputs(c.FirstPostgres(), logParser)
		} else {
			var err error
			c.LogParser, err = NewLogParser(logParser, beginTime, endTime, prefix, logfile, hbaConfigFile)
			if err != nil {
				c.LogParserConfigErr = fmt.Errorf("Invalid input for logparser: %v", err)
			}
		}
	}

	c.CompareConfig = compareConfig
	c.CompareConfigBaseServer = compareConfigBaseServer
	if c.CompareConfigBaseServer != "" && len(c.CompareConfig) == 0 {
		return nil, fmt.Errorf("with base server, at least one connection string is required")
	}

	if err := c.MainServer.Validate(); err != nil {
		return nil, err
	}

	c.PprofAddr = strings.TrimSpace(pprofAddr)
	return c, nil
}

func LoadConfig(configPath string) (*Config, error) {
	v := viper.New()
	v.SetConfigType("toml")
	v.SetConfigName("kshieldconfig")

	if configPath == "" {
		configPath = "."
	}
	v.AddConfigPath(configPath)

	c := &Config{}

	err := v.ReadInConfig()
	if err != nil {
		return c, fmt.Errorf("fatal error config file: %v", err)
	}
	err = v.Unmarshal(c, func(dc *mapstructure.DecoderConfig) {
		dc.TagName = "toml"
	})
	if err != nil {
		return c, fmt.Errorf("unmarshal: %v", err)
	}
	c.StorageSet = v.IsSet("storage")

	if c.Postgres != nil {
		if c.Postgres.SSLmode == "" {
			c.Postgres.SSLmode = "disable"
		}
	}

	return c, nil
}

// PostgresTargets expands [postgres].dbname into one target per database (comma-separated or single).
func (c *Config) PostgresTargets() []*postgresdb.Postgres {
	if c == nil || c.Postgres == nil {
		return nil
	}
	return c.Postgres.ExpandTargets()
}

// FirstPostgres returns the first expanded postgres target for single-connection flows.
func (c *Config) FirstPostgres() *postgresdb.Postgres {
	targets := c.PostgresTargets()
	if len(targets) > 0 {
		return targets[0]
	}
	if c != nil {
		return c.Postgres
	}
	return nil
}

func ReadInput(msg, detault string) string {
	reader := bufio.NewReader(os.Stdin)

	fmt.Print("> " + msg)
	if detault != "" {
		fmt.Print(" [" + detault + "]")
	}
	fmt.Print(": ")
	input, err := reader.ReadString('\n')
	if err != nil {
		fmt.Println("Invalid input for logparser:", err)
		os.Exit(1)
	}
	input = strings.TrimSuffix(input, "\n")
	input = strings.Trim(input, `"`)
	input = strings.Trim(input, "'")

	if input == "" {
		return detault
	}

	return input
}

func getLogParserInputs(postgresConf *postgresdb.Postgres, command string) (*LogParser, error) {

	if command == "" {
		return nil, fmt.Errorf("Invalid Choice, Please Try Again.")

	}

	hbaConfigSuggestion := ""
	prefixSuggestion := ""
	logfileSuggestion := ""
	if postgresConf != nil {
		store, _, err := postgresdb.Open(*postgresConf)
		if err == nil {
			defer func() { _ = store.Close() }()
			prefixSuggestion, _ = utils.GetLoglinePrefix(context.Background(), store)
			dataDir, _ := utils.GetDataDirectory(context.Background(), store)
			if dataDir != "" {
				logfileSuggestion = dataDir + "/log/*.log"
			}

			if command == cons.LogParserCMD_HBAUnusedLines || command == cons.LogParserCMD_All {
				hbaConfigSuggestion, _ = utils.GetHBAFilePath(context.Background(), store)
				if _, err := os.Stat(hbaConfigSuggestion); err != nil {
					hbaConfigSuggestion = ""
				}
			}
		}
	}

	prefix := ReadInput("Enter Log Line Prefix", prefixSuggestion)
	logfile := ReadInput("Enter Log File Path", logfileSuggestion)
	beginTime := ReadInput("Enter Begin Time (format: 2006-01-02 15:04:05) [optional]", "")
	endTime := ReadInput("Enter End Time (format: 2006-01-02 15:04:05) [optional]", "")

	// var ipfile string
	// if command == cons.LogParserCMD_MismatchIPs {
	// 	ipfile = reader.Read("Enter IP File Path: ")
	// }

	var hbaConfigFile string
	if command == cons.LogParserCMD_HBAUnusedLines || command == cons.LogParserCMD_All {
		hbaConfigFile = ReadInput("Enter pg_hba.conf File Path", hbaConfigSuggestion)
	}

	l, err := NewLogParser(command, beginTime, endTime, prefix, logfile, hbaConfigFile)
	if err != nil {
		return nil, fmt.Errorf("Invalid input for logparser: %v", err)
	}

	return l, nil
}

func MustNewConfig() *Config {
	config, err := NewConfig()
	if err != nil {
		fmt.Println("Can't create config")
		fmt.Println(err)
		os.Exit(1)
	}

	return config
}

// Add this helper type and methods for handling multiple string flags
type compareConfigFlag []string

func (s *compareConfigFlag) String() string {
	return fmt.Sprintf("%v", *s)
}

func (s *compareConfigFlag) Set(value string) error {
	if s == nil {
		return fmt.Errorf("compareConfigFlag is nil")
	}

	if value == "" {
		return fmt.Errorf("empty string is not allowed")
	}

	for _, v := range *s {
		if v == value {
			return fmt.Errorf("duplicate connection string: %s", value)
		}
	}

	*s = append(*s, value)
	return nil
}
