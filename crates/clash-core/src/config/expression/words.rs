//! The operators and functions, by the names they have in an expression.

names! {
    Operator {
        Or = "or",
        And = "and",
        Alternative = "//",
        Equal = "==",
        NotEqual = "!=",
        Less = "<",
        LessEqual = "<=",
        Greater = ">",
        GreaterEqual = ">=",
        Add = "+",
        Subtract = "-",
        Multiply = "*",
        Divide = "/",
        Modulo = "%",
    }
}

names! {
    Function {
        Length = "length",
        Type = "type",
        Keys = "keys",
        Has = "has",
        Contains = "contains",
        Select = "select",
        Sub = "sub",
        Test = "test",
        Split = "split",
        Join = "join",
        Upcase = "upcase",
        Downcase = "downcase",
        Trim = "trim",
        ToString = "tostring",
        ToNumber = "tonumber",
        Not = "not",
        Reverse = "reverse",
        Sort = "sort",
        Unique = "unique",
        Flatten = "flatten",
        Any = "any",
        All = "all",
        Map = "map",
        MapValues = "map_values",
        Filter = "filter",
        ToEntries = "to_entries",
        FromEntries = "from_entries",
        WithEntries = "with_entries",
        AnyMatch = "any_c",
        AllMatch = "all_c",
    }
}
