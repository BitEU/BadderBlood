<#
    EmployeePersona.ps1 - BadderBlood employee master record generator.

    Produces ONE row per person covering everything BadderBlood knows or
    invents about them: AD attributes, employment and compensation, attendance,
    performance, the facts their resume and cover letter are built from, PII,
    medical and safety, plant access, and the sort of thing a coworker would
    know after twenty-five years on the same shift.

    This record is the source of truth. CreateUsers.ps1 builds the whole set
    FIRST and then populates Active Directory from it, and BadFS / BadSQL /
    BadIIS all read the same file, so a person's salary, hire date and resume
    can never disagree with each other.

    Deliberately NOT included: favourite ice cream flavour.
#>

# The company was founded on this date. Nobody predates it.
$script:BBFoundingDate = [datetime]'1994-02-03'

# ==============================================================================
# POOLS
# ==============================================================================
$script:BBBloodTypes   = @('O+','O+','O+','A+','A+','A+','B+','AB+','O-','A-','B-','AB-')
$script:BBMarital      = @('Single','Married','Married','Married','Divorced','Widowed','Separated')
$script:BBShirtSizes   = @('S','M','M','L','L','L','XL','XL','2XL','3XL')
$script:BBGloveSizes   = @('S','M','M','L','L','XL','XL')
$script:BBShoeSizes    = @('7','8','9','9.5','10','10.5','11','11.5','12','13','14')
$script:BBHealthTiers  = @('Employee Only','Employee + Spouse','Employee + Children','Family','Waived')
$script:BBPayGrades    = @('A1','A2','B1','B2','C1','C2','D1','D2','E1','E2')
$script:BBClearance    = @('None','None','None','None','Confidential','Secret')
$script:BBRatings      = @('Exceeds','Meets','Meets','Meets','Meets','Needs Improvement','Outstanding')
$script:BBLateReasons  = @(
    'Traffic on Route 401','Childcare','Car trouble','Overslept','Weather','Train crossing',
    'Doctor appointment','Bus was late','Snow on the overpass','Flat tire','No reason given'
)
$script:BBAllergies    = @('None','None','None','None','Penicillin','Latex','Peanuts','Bee stings','Shellfish','Sulfa drugs','Pollen')
$script:BBRestrictions = @('None','None','None','None','None','No lifting over 25 lbs','No ladder work','Light duty - back','Hearing protection required','No overhead reaching')
$script:BBDietary      = @('None','None','None','None','Vegetarian','Gluten free','No pork','Lactose intolerant','Vegan','Diabetic')
$script:BBCoffeeOrder  = @(
    'Black, two sugars','Black','Cream and sugar','Decaf, hazelnut','Tea - no sugar','Energy drink',
    'Instant from the tin','Brings own thermos','Triple cream','Does not drink coffee','Whatever is in the pot'
)
$script:BBPotluck      = @(
    'Seven layer dip','Store bought cookies','The good potato salad','Chili - too spicy','Deviled eggs',
    'Nothing, forgets every year','Pulled pork','Jello salad','A bag of ice','Homemade bread','Those meatballs'
)
$script:BBKnownFor     = @(
    'Knows where every die is stored','Never takes a sick day','The one who fixes the vending machine',
    'Has a story about the 1998 flood','Does the Super Bowl squares','Brings donuts on Fridays',
    'Can hear a bad bearing from across the plant','Keeps the softball trophy on their desk',
    'Remembers everyone birthday','Only one who can run the old stitcher','Takes the worst parking spot on purpose',
    'Prints everything out','Has the loudest radio','Never answers email','First one in the lot every morning'
)
$script:BBRunningJoke  = @(
    'Still owes the coffee fund','Claims they are retiring next year','The parking spot incident',
    'Backed the forklift into the dock door in 2011','Never wins the raffle','Thinks the corrugator is haunted',
    'Lost the bet about the Shelbyville game','Microwaved fish once','Brought the wrong cake',
    'Calls every machine the wrong name','None'
)
$script:BBRadio        = @('Classic rock','Country','Sports talk','Oldies','Spanish language','Podcasts','Whatever is on','Nothing - earplugs')
$script:BBToolbox      = @('Snap-on','Craftsman','Harbor Freight','Matco','Mac Tools','Husky','Inherited from their father','Company issued')
$script:BBVehicleMake  = @('Ford','Chevrolet','Dodge','Toyota','Honda','Nissan','Subaru','Jeep','GMC','Hyundai','Kia','Buick')
$script:BBVehicleModel = @{
    'Ford'      = 'F-150'
    'Chevrolet' = 'Silverado'
    'Dodge'     = 'Ram 1500'
    'Toyota'    = 'Camry'
    'Honda'     = 'Civic'
    'Nissan'    = 'Altima'
    'Subaru'    = 'Outback'
    'Jeep'      = 'Grand Cherokee'
    'GMC'       = 'Sierra'
    'Hyundai'   = 'Elantra'
    'Kia'       = 'Sorento'
    'Buick'     = 'LeSabre'
}
$script:BBVehicleColor = @('White','Black','Silver','Red','Blue','Grey','Green','Maroon','Tan')
$script:BBUniversities = @(
    'Springfield A&M','Springfield Community College','Shelbyville State','Capital City University',
    'Ogdenville Technical Institute','Springfield Heights Institute of Technology','State University',
    'North Haverbrook College','Capital City Trade School'
)
$script:BBDegrees      = @('High School Diploma','GED','Associate of Applied Science','Associate of Arts',
                           'Bachelor of Science','Bachelor of Arts','Trade Certificate','Apprenticeship',
                           'Master of Business Administration')
$script:BBMajors       = @('Industrial Technology','Business Administration','Mechanical Engineering','Accounting',
                           'Human Resources','Supply Chain Management','Packaging Science','Welding Technology',
                           'Information Systems','Occupational Safety','General Studies','Criminal Justice')
$script:BBPriorEmp     = @(
    'Shelbyville Paper Products','Ogdenville Container','Capital City Packaging','Springfield Wire Works',
    'Try-N-Save Distribution','Mapleton Corrugated','Riverside Folding Carton','Nortrop Pallet Co',
    'Buzz Cola Bottling','Southern Cracker','Gulp N Blow','Spiffy Cleaners','US Army','Self employed'
)
$script:BBCerts        = @(
    'Forklift Operator','OSHA 10','OSHA 30','Lockout/Tagout','First Aid/CPR','Six Sigma Green Belt',
    'Six Sigma Black Belt','ISO 9001 Internal Auditor','HAZMAT Awareness','Confined Space','Welding - AWS D1.1',
    'CDL Class A','Crane Signalperson','Respirator Fit','None'
)
$script:BBLanguages    = @('English','English','English','English','English; Spanish','English; Spanish','English; Portuguese','English; Polish','English; Tagalog')
$script:BBBranches     = @('Army','Navy','Air Force','Marine Corps','National Guard','Coast Guard')
$script:BBBanks        = @('Springfield Savings & Loan','First Bank of Springfield','Capital City Credit Union',
                           'Shelbyville Federal','Ogdenville Trust','Paycard - no account')
$script:BBObjective    = @(
    'Looking to bring my plant floor experience to a stable company close to home.',
    'Seeking to grow into a supervisory role in corrugated manufacturing.',
    'Experienced operator looking for steady first shift work.',
    'Detail oriented professional seeking a long term role with room to advance.',
    'Returning to manufacturing after time in logistics.',
    'Interested in moving from temp to direct hire.'
)
$script:BBTone         = @('Earnest','Overly formal','Confident','Template with the wrong company name left in',
                           'Brief','Enthusiastic','Clearly written by a relative')
$script:BBRelations    = @('Spouse','Mother','Father','Sister','Brother','Son','Daughter','Friend','Neighbor','Partner')
$script:BBStreets      = @('Evergreen Terrace','Maple Street','Spruce Street','Plympton Street','Highland Avenue',
                           'Mill Road','Industrial Parkway','Elm Street','Oak Hollow Road','Shelbyville Pike',
                           'Dogwood Lane','Riverside Drive','Pine Ridge Court')

# People live near the plant they work at. Springfield staff come from the
# surrounding towns; the small Chicago plant draws from the city and its
# suburbs. Nobody commutes between the two.
$script:BBTownsByPlant = @{
    'Springfield' = @('Springfield','Springfield','Springfield','Springfield','Shelbyville','Ogdenville','North Haverbrook','Capital City')
    'Chicago'     = @('Chicago','Chicago','Cicero','Berwyn','Oak Park','Naperville','Joliet')
}

# ==============================================================================
# HELPERS
# ==============================================================================
function Get-BBTenureYears {
    <#
      Tenure is correlated with level: you do not become a plant manager in
      your first month. Staff skew recent but keep a long tail, because plant
      floors are full of people who have been there since the Clinton years.
    #>
    param([int]$Level, [datetime]$AsOf)

    $maxPossible = [int][math]::Floor(($AsOf - $script:BBFoundingDate).TotalDays / 365.25)

    switch ($Level) {
        1       { $lo = 12; $hi = 30 }
        2       { $lo = 12; $hi = 30 }
        3       { $lo = 8;  $hi = 25 }
        4       { $lo = 6;  $hi = 20 }
        5       { $lo = 4;  $hi = 18 }
        7       { $lo = 3;  $hi = 15 }
        8       { $lo = 0;  $hi = 20 }
        default { throw "Get-BBTenureYears: no tenure band for level '$Level'. Valid levels are 1-5, 7 and 8 (see the Level column of BadderBlood\AD_Data\jobtitles.csv)." }
    }
    if ($hi -gt $maxPossible) { $hi = $maxPossible }
    if ($lo -gt $hi)          { $lo = [math]::Max(0, $hi - 2) }

    if ($Level -ge 8) {
        # Two draws, keep the lower: most staff are newer, some are lifers.
        $a = Get-Random -Minimum $lo -Maximum ($hi + 1)
        $b = Get-Random -Minimum $lo -Maximum ($hi + 1)
        return [math]::Min($a, $b)
    }
    return (Get-Random -Minimum $lo -Maximum ($hi + 1))
}

function Get-BBHireDate {
    param([int]$Level, [datetime]$AsOf)
    $years = Get-BBTenureYears -Level $Level -AsOf $AsOf
    $d = $AsOf.AddYears(-$years).AddDays(-(Get-Random -Minimum 0 -Maximum 365))
    if ($d -lt $script:BBFoundingDate) { $d = $script:BBFoundingDate.AddDays((Get-Random -Minimum 0 -Maximum 120)) }
    # People start on a weekday, usually a Monday.
    while ($d.DayOfWeek -eq [DayOfWeek]::Saturday -or $d.DayOfWeek -eq [DayOfWeek]::Sunday) { $d = $d.AddDays(1) }
    return $d
}

function Get-BBLevelComp {
    <# Annual base salary bands by level. Level 6 does not exist. #>
    param([int]$Level)
    $bands = @{
        1 = @{ Min = 310000; Max = 420000; BonusMin = 25; BonusMax = 45 }
        2 = @{ Min = 205000; Max = 310000; BonusMin = 18; BonusMax = 35 }
        3 = @{ Min = 155000; Max = 235000; BonusMin = 14; BonusMax = 26 }
        4 = @{ Min = 118000; Max = 172000; BonusMin = 10; BonusMax = 20 }
        5 = @{ Min =  88000; Max = 134000; BonusMin =  7; BonusMax = 15 }
        7 = @{ Min =  62000; Max =  92000; BonusMin =  3; BonusMax =  9 }
        8 = @{ Min =  38000; Max =  71000; BonusMin =  0; BonusMax =  6 }
    }
    if (-not $bands.ContainsKey($Level)) {
        throw "Get-BBLevelComp: no salary band for level '$Level'. Valid levels are 1-5, 7 and 8 (see the Level column of BadderBlood\AD_Data\jobtitles.csv)."
    }
    return $bands[$Level]
}

function Get-BBPick { param([array]$Pool) return $Pool[(Get-Random -Minimum 0 -Maximum $Pool.Count)] }

function Get-BBDateString {
    param($D)
    if ($D -isnot [datetime]) {
        $typeName = if ($null -eq $D) { 'null' } else { $D.GetType().FullName }
        throw "Get-BBDateString: expected a [datetime], got $typeName ('$D')."
    }
    return $D.ToString('yyyy-MM-dd')
}

$script:BBTrades = @('Welding Technology','Industrial Maintenance','Machine Tool Technology',
                     'HVAC', 'Industrial Electrical', 'Millwright', 'Diesel Mechanics')

function Get-BBSchooling {
    <#
      Degree, major and school have to agree with each other. Half a plant
      floor never went past high school, and the ones who did a trade did it
      at a technical college, not a liberal arts department.
    #>
    $roll = Get-Random -Minimum 1 -Maximum 101
    if ($roll -le 34) {
        return @{ Degree = (Get-BBPick @('High School Diploma','High School Diploma','GED'))
                  Major  = ''
                  School = (Get-BBPick @('Springfield High','Shelbyville High','Ogdenville High','Capital City High','West Springfield High')) }
    }
    if ($roll -le 58) {
        return @{ Degree = (Get-BBPick @('Trade Certificate','Apprenticeship'))
                  Major  = (Get-BBPick $script:BBTrades)
                  School = (Get-BBPick @('Ogdenville Technical Institute','Capital City Trade School','Springfield Community College')) }
    }
    if ($roll -le 76) {
        return @{ Degree = 'Associate of Applied Science'
                  Major  = (Get-BBPick $script:BBMajors)
                  School = (Get-BBPick @('Springfield Community College','Ogdenville Technical Institute','Shelbyville State')) }
    }
    if ($roll -le 95) {
        return @{ Degree = (Get-BBPick @('Bachelor of Science','Bachelor of Arts'))
                  Major  = (Get-BBPick $script:BBMajors)
                  School = (Get-BBPick @('Springfield A&M','Shelbyville State','Capital City University','State University','North Haverbrook College')) }
    }
    return @{ Degree = 'Master of Business Administration'
              Major  = 'Business Administration'
              School = (Get-BBPick @('Capital City University','Springfield A&M','State University')) }
}

function New-BBSSN {
    return ("{0:D3}-{1:D2}-{2:D4}" -f (Get-Random -Minimum 101 -Maximum 899),
            (Get-Random -Minimum 10 -Maximum 99), (Get-Random -Minimum 1000 -Maximum 9999))
}

# ==============================================================================
# THE RECORD
# ==============================================================================
function New-EmployeePersona {
    <#
      .SYNOPSIS
        Builds one complete employee master record.
      .PARAMETER Core
        Hashtable from CreateUsers with the AD-facing basics already decided:
        SamAccountName, FirstName, LastName, DisplayName, DeptCode, Department,
        Title, Level, Office, OfficeCity, OfficeState, WorkPhone, EmployeeID,
        TargetOU, EmployeeType.
    #>
    param(
        [hashtable]$Core,
        [datetime]$AsOf = (Get-Date)
    )

    # Every field below is copied straight into the master record that AD,
    # BadFS, BadSQL and BadIIS all read. A missing one is a bug in the caller
    # (New-EmployeeMasterSet in CreateUsers.ps1), not something to paper over.
    if ($null -eq $Core) { throw "New-EmployeePersona: -Core was not supplied." }
    $required = @('SamAccountName','EmployeeID','FirstName','LastName','DisplayName','UserPrincipalName',
                  'WorkEmail','DeptCode','Department','Title','Level','Office','OfficeCity','WorkPhone',
                  'TargetOU','EmployeeType')
    $missing = @($required | Where-Object { -not $Core.ContainsKey($_) -or [string]::IsNullOrWhiteSpace([string]$Core[$_]) })
    if ($missing.Count -gt 0) {
        throw "New-EmployeePersona: Core hashtable for SamAccountName '$($Core.SamAccountName)' is missing or has empty value(s) for: $($missing -join ', '). Check New-EmployeeMasterSet in BadderBlood\AD_Users_Create\CreateUsers.ps1 and the department/title/office CSVs in BadderBlood\AD_Data."
    }
    if (-not $script:BBTownsByPlant.ContainsKey([string]$Core.OfficeCity)) {
        throw "New-EmployeePersona: OfficeCity '$($Core.OfficeCity)' for '$($Core.SamAccountName)' (Office '$($Core.Office)') is not a known plant city. Known: $($script:BBTownsByPlant.Keys -join ', '). Check the City column of BadderBlood\AD_Data\offices.csv."
    }

    $level    = [int]$Core.Level
    $hire    = Get-BBHireDate -Level $level -AsOf $AsOf
    $tenure   = [math]::Round((($AsOf - $hire).TotalDays / 365.25), 1)
    $comp     = Get-BBLevelComp -Level $level
    $salary   = Get-Random -Minimum $comp.Min -Maximum ($comp.Max + 1)
    $bonus    = Get-Random -Minimum $comp.BonusMin -Maximum ($comp.BonusMax + 1)
    $hourly   = [math]::Round($salary / 2080, 2)
    $isHourly = ($level -ge 7)

    # Age has to make sense against tenure: nobody was hired at eleven.
    $minAge   = [int]([math]::Ceiling($tenure)) + 18
    $age      = Get-Random -Minimum $minAge -Maximum ([math]::Max($minAge + 1, 66))
    $dob      = $AsOf.AddYears(-$age).AddDays(-(Get-Random -Minimum 0 -Maximum 365))

    $retireAt = $dob.AddYears(65)
    $marital  = Get-BBPick $script:BBMarital
    $deps     = if ($marital -eq 'Married') { Get-Random -Minimum 0 -Maximum 5 } else { Get-Random -Minimum 0 -Maximum 3 }

    # Which plant they work at drives where they live and how far they drive.
    # OfficeCity is validated above to be one of the $script:BBTownsByPlant keys.
    $plantCity = [string]$Core.OfficeCity
    $plantName = if ($plantCity -eq 'Chicago') { 'Plant 2 - Chicago' } else { 'Plant 1 - Springfield' }
    $townPool  = $script:BBTownsByPlant[$plantCity]
    $homeTown  = Get-BBPick $townPool
    $commute   = if ($homeTown -eq $plantCity) { Get-Random -Minimum 1 -Maximum 16 } else { Get-Random -Minimum 12 -Maximum 55 }

    $lateLife = [int]([math]::Round($tenure * (Get-Random -Minimum 0 -Maximum 7)))
    $vehMake  = Get-BBPick $script:BBVehicleMake
    if (-not $script:BBVehicleModel.ContainsKey($vehMake)) {
        throw "New-EmployeePersona: vehicle make '$vehMake' in `$script:BBVehicleMake has no entry in `$script:BBVehicleModel (EmployeePersona.ps1)."
    }
    $vehModel = $script:BBVehicleModel[$vehMake]

    # A GED or a high school diploma has no major, and a trade certificate is
    # in a trade rather than in Business Administration.
    $school = Get-BBSchooling

    $priorCount = if ($tenure -ge 20) { 1 } else { Get-Random -Minimum 1 -Maximum 4 }
    $priors     = @(1..$priorCount | ForEach-Object { Get-BBPick $script:BBPriorEmp })
    $certs      = @(1..(Get-Random -Minimum 1 -Maximum 5) | ForEach-Object { Get-BBPick $script:BBCerts }) | Sort-Object -Unique

    $isVet = ((Get-Random -Minimum 1 -Maximum 100) -le 11)
    $isUnion = ($level -ge 7 -and $Core.DeptCode -in @('PRD','WHS','ENG','SAF'))

    $rec = [ordered]@{
        # ---- identity ----------------------------------------------------
        SamAccountName        = $Core.SamAccountName
        EmployeeID            = $Core.EmployeeID
        FirstName             = $Core.FirstName
        LastName              = $Core.LastName
        DisplayName           = $Core.DisplayName
        Nickname              = if ((Get-Random -Minimum 1 -Maximum 100) -le 25) { Get-BBPick @('Bud','Red','Tiny','Doc','Sarge','Junior','Ace','Smitty','Chief','Moose') } else { '' }
        UserPrincipalName     = $Core.UserPrincipalName
        WorkEmail             = $Core.WorkEmail
        DeptCode              = $Core.DeptCode
        Department            = $Core.Department
        Title                 = $Core.Title
        Level                 = $level
        ManagerSam            = ''      # filled in by the second pass
        ManagerName           = ''
        TargetOU              = $Core.TargetOU
        Office                = $Core.Office
        Plant                 = $plantName
        WorkPhone             = $Core.WorkPhone
        Extension             = (Get-Random -Minimum 1000 -Maximum 9999)
        EmployeeType          = $Core.EmployeeType

        # ---- employment --------------------------------------------------
        HireDate              = Get-BBDateString $hire
        ServiceYears          = $tenure
        OriginalHireDate      = Get-BBDateString $hire
        IsRehire              = if ((Get-Random -Minimum 1 -Maximum 100) -le 7) { 'Yes' } else { 'No' }
        EmploymentStatus      = if ((Get-Random -Minimum 1 -Maximum 100) -le 3) { 'Leave of Absence' } else { 'Active' }
        WorkSchedule          = if ((Get-Random -Minimum 1 -Maximum 100) -le 9) { 'Part Time' } else { 'Full Time' }
        Shift                 = if ($level -ge 7 -and $Core.DeptCode -in @('PRD','WHS','ENG')) { Get-BBPick @('1st Shift','1st Shift','2nd Shift','3rd Shift') } else { 'Day' }
        ShiftDifferentialPct  = if ($level -ge 7) { Get-BBPick @(0,0,0,10,15) } else { 0 }
        CostCenter            = "CC-$((Get-Random -Minimum 1000 -Maximum 9999))"
        PayGrade              = Get-BBPick $script:BBPayGrades
        SeniorityRank         = 0       # filled in by the second pass
        UnionLocal            = if ($isUnion) { 'IBEW Local 1407' } else { '' }
        UnionMember           = if ($isUnion) { 'Yes' } else { 'No' }
        UnionSteward          = if ($isUnion -and (Get-Random -Minimum 1 -Maximum 100) -le 5) { 'Yes' } else { 'No' }
        LastPromotionDate     = if ($tenure -gt 3) { Get-BBDateString $AsOf.AddDays(-(Get-Random -Minimum 200 -Maximum 2200)) } else { '' }
        PromotionCount        = [int]([math]::Floor($tenure / (Get-Random -Minimum 4 -Maximum 9)))
        RetirementEligible    = Get-BBDateString $retireAt
        YearsToRetirement     = [math]::Round((($retireAt - $AsOf).TotalDays / 365.25), 1)

        # ---- compensation ------------------------------------------------
        PayType               = if ($isHourly) { 'Hourly' } else { 'Salary' }
        BaseSalary            = $salary
        HourlyRate            = $hourly
        BonusPct              = $bonus
        StockOptions          = if ($level -le 4) { Get-Random -Minimum 500 -Maximum 12000 } else { 0 }
        LastRaiseDate         = Get-BBDateString $AsOf.AddDays(-(Get-Random -Minimum 30 -Maximum 700))
        LastRaisePct          = [math]::Round((Get-Random -Minimum 0 -Maximum 65) / 10, 1)
        OTEligible            = if ($isHourly) { 'Yes' } else { 'No' }
        YTDOvertimeHours      = if ($isHourly) { Get-Random -Minimum 0 -Maximum 420 } else { 0 }
        YTDGrossPay           = [int]($salary * ((Get-Random -Minimum 60 -Maximum 115) / 100))
        Retirement401kPct     = Get-BBPick @(0,0,2,3,4,5,6,6,8,10,15)
        Retirement401kBalance = Get-Random -Minimum 0 -Maximum ([int]($salary * [math]::Max(1, $tenure) * 0.4) + 1000)
        PensionVested         = if ($tenure -ge 5) { 'Yes' } else { 'No' }
        HealthPlanTier        = Get-BBPick $script:BBHealthTiers
        HSAEnrolled           = Get-BBPick @('Yes','No','No')
        LifeInsuranceMultiple = Get-BBPick @('1x','1x','2x','2x','3x')
        GarnishmentActive     = if ((Get-Random -Minimum 1 -Maximum 100) -le 4) { 'Yes' } else { 'No' }
        DirectDepositBank     = Get-BBPick $script:BBBanks
        DirectDepositLast4    = "{0:D4}" -f (Get-Random -Minimum 0 -Maximum 9999)

        # ---- attendance and the small stuff ------------------------------
        AttendanceOccurrences = Get-Random -Minimum 0 -Maximum 12
        TimesLateYTD          = Get-Random -Minimum 0 -Maximum 24
        TimesLateLifetime     = $lateLife
        MostCommonLateReason  = Get-BBPick $script:BBLateReasons
        NoCallNoShows         = Get-BBPick @(0,0,0,0,0,1,1,2,3)
        UnplannedAbsencesYTD  = Get-Random -Minimum 0 -Maximum 14
        PTOAccruedHours       = Get-Random -Minimum 0 -Maximum 220
        PTOUsedHours          = Get-Random -Minimum 0 -Maximum 180
        SickHoursRemaining    = Get-Random -Minimum 0 -Maximum 80
        LastAbsenceDate       = Get-BBDateString $AsOf.AddDays(-(Get-Random -Minimum 1 -Maximum 400))
        PerfectAttendanceYrs  = Get-BBPick @(0,0,0,0,1,1,2,3,5,9)
        AvgBadgeInTime        = "{0:D2}:{1:D2}" -f (Get-Random -Minimum 5 -Maximum 9), (Get-Random -Minimum 0 -Maximum 59)
        AvgBadgeOutTime       = "{0:D2}:{1:D2}" -f (Get-Random -Minimum 14 -Maximum 19), (Get-Random -Minimum 0 -Maximum 59)
        FridgeOffenses        = Get-BBPick @(0,0,0,0,0,1,1,2,4)
        ParkingViolations     = Get-BBPick @(0,0,0,1,1,2,5)

        # ---- performance and HR ------------------------------------------
        LastReviewDate        = Get-BBDateString $AsOf.AddDays(-(Get-Random -Minimum 20 -Maximum 400))
        LastReviewRating      = Get-BBPick $script:BBRatings
        PriorReviewRating     = Get-BBPick $script:BBRatings
        OnPIP                 = if ((Get-Random -Minimum 1 -Maximum 100) -le 4) { 'Yes' } else { 'No' }
        # Roughly one person in six has a written warning on file. Verbal
        # warnings are commoner; suspensions are rare.
        WrittenWarnings       = Get-BBPick @(0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,1,2,3)
        VerbalWarnings        = Get-BBPick @(0,0,0,0,0,0,0,1,1,1,2,3)
        SuspensionDays        = if ((Get-Random -Minimum 1 -Maximum 101) -le 4) { Get-BBPick @(1,1,3,5) } else { 0 }
        GrievancesFiled       = if ($isUnion) { Get-BBPick @(0,0,0,1,2) } else { 0 }
        EmployeeOfMonthCount  = Get-BBPick @(0,0,0,0,1,1,2,4)
        SuggestionsSubmitted  = Get-Random -Minimum 0 -Maximum 15
        TrainingHoursYTD      = Get-Random -Minimum 0 -Maximum 60
        MandatoryTrainingDue  = Get-BBPick @('Current','Current','Current','Overdue - Safety','Overdue - Harassment','Overdue - Cyber')
        FlightRisk            = Get-BBPick @('Low','Low','Low','Medium','High')
        SuccessionCandidate   = if ($level -le 5 -and (Get-Random -Minimum 1 -Maximum 100) -le 18) { 'Yes' } else { 'No' }
        SafetyCommitteeYears  = Get-BBPick @(0,0,0,0,1,2,3,7)

        # ---- education, resume and cover letter --------------------------
        HighSchool            = if ($plantCity -eq 'Chicago') { Get-BBPick @('Lane Tech','Whitney Young','Oak Park River Forest','Cicero East') } else { Get-BBPick @('Springfield High','Shelbyville High','Ogdenville High','Capital City High','West Springfield High') }
        University            = $school.School
        Degree                = $school.Degree
        Major                 = $school.Major
        GradYear              = $dob.Year + (Get-Random -Minimum 18 -Maximum 26)
        GPA                   = [math]::Round((Get-Random -Minimum 200 -Maximum 400) / 100, 2)
        PriorEmployers        = ($priors -join '; ')
        YearsPriorExperience  = Get-Random -Minimum 0 -Maximum ([math]::Max(1, $age - 20))
        Certifications        = ($certs -join '; ')
        Languages             = Get-BBPick $script:BBLanguages
        MilitaryVeteran       = if ($isVet) { 'Yes' } else { 'No' }
        MilitaryBranch        = if ($isVet) { Get-BBPick $script:BBBranches } else { '' }
        MilitaryYears         = if ($isVet) { Get-Random -Minimum 2 -Maximum 22 } else { 0 }
        CareerObjective       = Get-BBPick $script:BBObjective
        CoverLetterTone       = Get-BBPick $script:BBTone
        ReferenceName         = ''      # filled in by the second pass from real coworkers
        ReferencePhone        = "555-{0:D4}" -f (Get-Random -Minimum 0 -Maximum 9999)

        # ---- personal ----------------------------------------------------
        DateOfBirth           = Get-BBDateString $dob
        Age                   = $age
        SSN                   = New-BBSSN
        DriversLicense        = "S{0:D8}" -f (Get-Random -Minimum 0 -Maximum 99999999)
        DLState               = Get-BBPick @('IL','IL','IL','IN','WI','MO')
        DLExpiry              = Get-BBDateString $AsOf.AddDays((Get-Random -Minimum -400 -Maximum 1800))
        PassportNumber        = if ((Get-Random -Minimum 1 -Maximum 100) -le 35) { "{0:D9}" -f (Get-Random -Minimum 100000000 -Maximum 999999999) } else { '' }
        BloodType             = Get-BBPick $script:BBBloodTypes
        HomeAddress           = "{0} {1}" -f (Get-Random -Minimum 1 -Maximum 9999), (Get-BBPick $script:BBStreets)
        HomeCity              = $homeTown
        HomeState             = 'IL'
        HomeZip               = if ($plantCity -eq 'Chicago') { "{0:D5}" -f (Get-Random -Minimum 60601 -Maximum 60827) } else { "{0:D5}" -f (Get-Random -Minimum 62701 -Maximum 62799) }
        HomePhone             = "555-{0:D4}" -f (Get-Random -Minimum 0 -Maximum 9999)
        PersonalCell          = "555-{0:D4}" -f (Get-Random -Minimum 0 -Maximum 9999)
        PersonalEmail         = ("{0}.{1}@{2}" -f $Core.FirstName, $Core.LastName, (Get-BBPick @('mailbox.com','springfieldmail.net','webmail.org','fastmail.us'))).ToLower()
        MaritalStatus         = $marital
        SpouseName            = if ($marital -eq 'Married') { (Get-BBPick @('Pat','Chris','Jamie','Alex','Morgan','Terry','Jordan','Casey')) + ' ' + $Core.LastName } else { '' }
        DependentCount        = $deps
        CommuteMiles          = $commute
        EmergencyContactName  = (Get-BBPick @('Pat','Chris','Jamie','Alex','Morgan','Terry','Dale','Robin')) + ' ' + $Core.LastName
        EmergencyContactRel   = Get-BBPick $script:BBRelations
        EmergencyContactPhone = "555-{0:D4}" -f (Get-Random -Minimum 0 -Maximum 9999)

        # ---- medical and safety ------------------------------------------
        LastPhysicalDate      = Get-BBDateString $AsOf.AddDays(-(Get-Random -Minimum 10 -Maximum 900))
        Allergies             = Get-BBPick $script:BBAllergies
        MedicalRestrictions   = Get-BBPick $script:BBRestrictions
        DietaryRestrictions   = Get-BBPick $script:BBDietary
        HearingTestDate       = Get-BBDateString $AsOf.AddDays(-(Get-Random -Minimum 10 -Maximum 800))
        HearingLossFlag       = if ($tenure -gt 12 -and (Get-Random -Minimum 1 -Maximum 100) -le 22) { 'Yes' } else { 'No' }
        RespiratorFitDate     = Get-BBDateString $AsOf.AddDays(-(Get-Random -Minimum 10 -Maximum 700))
        VisionTestDate        = Get-BBDateString $AsOf.AddDays(-(Get-Random -Minimum 10 -Maximum 900))
        DrugScreenDate        = Get-BBDateString $hire.AddDays((Get-Random -Minimum 0 -Maximum 14))
        DrugScreenResult      = Get-BBPick @('Negative','Negative','Negative','Negative','Negative','Inconclusive - retested')
        WorkersCompClaims     = Get-BBPick @(0,0,0,0,0,1,1,2)
        LastInjuryDate        = if ((Get-Random -Minimum 1 -Maximum 100) -le 18) { Get-BBDateString $AsOf.AddDays(-(Get-Random -Minimum 30 -Maximum 2000)) } else { '' }
        SafetyIncidents       = Get-BBPick @(0,0,0,0,1,1,2,3)
        NearMissReports       = Get-Random -Minimum 0 -Maximum 9
        ForkliftCertExpiry    = Get-BBDateString $AsOf.AddDays((Get-Random -Minimum -200 -Maximum 1000))
        OSHA30Date            = Get-BBDateString $AsOf.AddDays(-(Get-Random -Minimum 100 -Maximum 2500))
        LOTOCertDate          = Get-BBDateString $AsOf.AddDays(-(Get-Random -Minimum 30 -Maximum 1200))
        FirstAidCertExpiry    = Get-BBDateString $AsOf.AddDays((Get-Random -Minimum -300 -Maximum 900))
        SafetyShoeSize        = Get-BBPick $script:BBShoeSizes
        ShirtSize             = Get-BBPick $script:BBShirtSizes
        GloveSize             = Get-BBPick $script:BBGloveSizes

        # ---- background ---------------------------------------------------
        BackgroundCheckDate   = Get-BBDateString $hire.AddDays(-(Get-Random -Minimum 3 -Maximum 30))
        BackgroundCheckResult = Get-BBPick @('Clear','Clear','Clear','Clear','Clear','Clear','Flagged - minor','Flagged - review')
        I9Verified            = Get-BBPick @('Yes','Yes','Yes','Yes','Pending')
        ClearanceLevel        = Get-BBPick $script:BBClearance

        # ---- plant access and IT ------------------------------------------
        BadgeNumber           = "B{0:D6}" -f (Get-Random -Minimum 0 -Maximum 999999)
        BadgeIssued           = Get-BBDateString $hire
        DoorAccessGroups      = (@('Main Entrance','Plant Floor','Dock','Office','Lab','Server Room','Tool Crib') | Get-Random -Count (Get-Random -Minimum 1 -Maximum 5)) -join '; '
        VPNEnabled            = if ($level -le 5) { 'Yes' } else { Get-BBPick @('No','No','Yes') }
        RemoteAccess          = if ($level -le 4) { 'Yes' } else { 'No' }
        LaptopAssetTag        = if ($level -le 5) { "LT-{0:D5}" -f (Get-Random -Minimum 0 -Maximum 99999) } else { '' }
        PhoneAssetTag         = if ($level -le 5) { "PH-{0:D5}" -f (Get-Random -Minimum 0 -Maximum 99999) } else { '' }
        MFAEnrolled           = Get-BBPick @('Yes','No','No','No')
        AdminRights           = if ($Core.DeptCode -in @('ITS','SEC','ESM') -and (Get-Random -Minimum 1 -Maximum 100) -le 55) { 'Yes' } else { 'No' }
        ITTicketsSubmitted    = Get-Random -Minimum 0 -Maximum 90
        LockoutsLast90d       = Get-BBPick @(0,0,0,0,1,1,2,6)
        SoftwareLicenses      = (@('Microsoft 365','AutoCAD','ArtiosCAD','SAP','Kiwiplan','Visio','Project') | Get-Random -Count (Get-Random -Minimum 1 -Maximum 4)) -join '; '

        # ---- vehicle and facility -----------------------------------------
        VehicleYear           = Get-Random -Minimum 1996 -Maximum 2027
        VehicleMake           = $vehMake
        VehicleModel          = $vehModel
        VehicleColor          = Get-BBPick $script:BBVehicleColor
        LicensePlate          = "{0}{1} {2:D3}" -f (Get-BBPick @('A','B','C','D','E','F','G','H')), (Get-Random -Minimum 10 -Maximum 99), (Get-Random -Minimum 0 -Maximum 999)
        ParkingSpot           = if ($level -le 4) { "Reserved {0}" -f (Get-Random -Minimum 1 -Maximum 30) } else { "Lot {0}" -f (Get-BBPick @('A','B','C','Overflow')) }
        LockerNumber          = if ($level -ge 7) { Get-Random -Minimum 1 -Maximum 400 } else { '' }
        ToolCribNumber        = if ($Core.DeptCode -in @('ENG','PRD')) { Get-Random -Minimum 1 -Maximum 200 } else { '' }
        DeskLocation          = if ($level -le 5) { "{0}-{1:D2}" -f (Get-BBPick @('Office North','Office South','Mezzanine')), (Get-Random -Minimum 1 -Maximum 40) } else { 'Plant Floor' }

        # ---- what the shift actually knows about them ---------------------
        CoffeeOrder           = Get-BBPick $script:BBCoffeeOrder
        PotluckDish           = Get-BBPick $script:BBPotluck
        Smoker                = Get-BBPick @('No','No','No','No','Yes','Vapes')
        SoftballTeam          = Get-BBPick @('','','Corrugator Crushers','Shipping Sluggers','Office Orioles','The Flat Sheets')
        FantasyFootball       = Get-BBPick @('Yes','No','No','Commissioner')
        RadioPreference       = Get-BBPick $script:BBRadio
        ToolboxBrand          = if ($Core.DeptCode -in @('ENG','PRD','WHS')) { Get-BBPick $script:BBToolbox } else { '' }
        CarpoolPartner        = ''      # filled in by the second pass
        BreakRoomSeat         = Get-BBPick @('By the window','Same chair every day','Does not take breaks','Eats in their truck','Corner table','Standing by the vending machine')
        VendingPreference     = Get-BBPick @('Peanut M&Ms','Those orange crackers','Coffee only','Diet soda','Nothing - brings lunch','Whatever is left')
        ChristmasPartyGoer    = Get-BBPick @('Every year','Never','Only for the raffle','Leaves early')
        KnownFor              = Get-BBPick $script:BBKnownFor
        RunningJoke           = Get-BBPick $script:BBRunningJoke
    }

    return $rec
}
