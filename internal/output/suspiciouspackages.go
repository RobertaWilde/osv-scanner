package output

import (
	"fmt"
	"io"
	"strings"

	"github.com/google/osv-scanner/v2/pkg/models"
	"github.com/jedib0t/go-pretty/v6/table"
)

func printSuspiciousPackagesTable(outputWriter io.Writer, terminalWidth int, vulnResult *models.VulnerabilityResults, markdown bool) {
	if len(vulnResult.SuspiciousPackages) == 0 {
		return
	}

	fmt.Fprintln(outputWriter)
	fmt.Fprintln(outputWriter, "Suspicious package names:")

	outputTable := newTable(outputWriter, terminalWidth)
	outputTable.AppendHeader(table.Row{"Package Name", "Similar Candidate", "Similarity", "Verdict"})
	for _, finding := range vulnResult.SuspiciousPackages {
		verdict := string(finding.Verdict)
		if len(finding.Reasons) > 0 {
			verdict = fmt.Sprintf("%s (%s)", verdict, strings.Join(finding.Reasons, ", "))
		}
		outputTable.AppendRow(table.Row{
			finding.PackageName,
			finding.SimilarCandidate,
			fmt.Sprintf("%.2f", finding.Similarity),
			verdict,
		})
	}

	if markdown {
		outputTable.RenderMarkdown()
	} else {
		outputTable.Render()
	}
}
